from __future__ import annotations

import contextlib
import json
import time
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx

_MAX_PROBE_BODY_BYTES = 262_144


_MAX_CATALOG_TOOLS = 500


_MAX_CATALOG_PAGES = 50


def _read_bounded_response(resp: httpx.Response, deadline: float) -> bytes:
    """Read an HTTP response with strict total byte cap and monotonic deadline (F14)."""
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_bytes():
        if time.monotonic() > deadline:
            raise TimeoutError("MCP server probe timed out")
        total += len(chunk)
        if total > _MAX_PROBE_BODY_BYTES:
            raise ValueError("MCP server response exceeded 256 KB limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_mcp_http_bytes(raw: bytes, content_type: str) -> dict[str, Any]:
    """Parse an MCP Streamable HTTP response (either plain JSON or text/event-stream SSE)."""
    ctype = (content_type or "").lower()
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in ctype:
        last_payload: dict[str, Any] | None = None
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            chunk = line[5:].strip()
            if not chunk or chunk == "[DONE]":
                continue
            try:
                parsed = json.loads(chunk)
                if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                    last_payload = parsed
            except json.JSONDecodeError:
                continue
        if last_payload is not None:
            return last_payload
        raise ValueError("MCP server returned an SSE stream with no JSON-RPC payload")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise TypeError("MCP server returned non-object JSON")
    return data


def _pinned_request_url(url: str, pinned_ip: str) -> tuple[str, str, dict[str, Any]]:
    """Build a pinned-IP URL + Host header + TLS SNI extension to prevent DNS rebinding (F6)."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    netloc = f"{ip_host}:{port}" if port else ip_host
    pinned_url = urlunparse(parsed._replace(netloc=netloc))
    host_header = f"{host}:{port}" if port else host
    extensions: dict[str, Any] = (
        {"sni_hostname": host.encode("ascii", errors="ignore")} if parsed.scheme == "https" else {}
    )
    return pinned_url, host_header, extensions


def _probe_mcp_tools(
    url: str,
    *,
    pinned_ip: str,
    auth_header: str | None = None,
    timeout_seconds: int = 15,
) -> list[dict[str, Any]]:
    """Connect to an MCP Streamable HTTP endpoint via pinned IP with strict byte/deadline bounds (F6, F14)."""
    pinned_url, host_header, extensions = _pinned_request_url(url, pinned_ip)
    headers: dict[str, str] = {
        "Host": host_header,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if auth_header:
        headers["Authorization"] = auth_header
    budget = max(3.0, min(float(timeout_seconds), 20.0))
    deadline = time.monotonic() + budget

    def _post_json(
        client: httpx.Client, payload: dict[str, Any], *, expect_body: bool = True
    ) -> tuple[int, dict[str, str], bytes]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("MCP server probe timed out")
        req = client.build_request("POST", pinned_url, headers=headers, json=payload, extensions=extensions)
        with client.stream(
            req.method, req.url, headers=req.headers, content=req.content, extensions=extensions
        ) as resp:
            if not expect_body:
                return resp.status_code, dict(resp.headers), b""
            raw = _read_bounded_response(resp, deadline)
            return resp.status_code, dict(resp.headers), raw

    timeout = httpx.Timeout(connect=min(5.0, budget), read=min(10.0, budget), write=5.0, pool=5.0)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        status, init_headers, init_raw = _post_json(
            client,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "conclave-core", "version": "0.1.0"},
                },
            },
        )
        if status >= 400:
            raise ValueError(f"MCP initialize failed (HTTP {status})")
        init_data = _parse_mcp_http_bytes(init_raw, init_headers.get("content-type", ""))
        if init_data.get("error"):
            code = (init_data["error"] or {}).get("code", "") if isinstance(init_data["error"], dict) else ""
            raise ValueError(f"MCP initialize returned JSON-RPC error{f' ({code})' if code else ''}")
        session_id = next((v for k, v in init_headers.items() if k.lower() == "mcp-session-id"), None)
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        with contextlib.suppress(httpx.HTTPError, TimeoutError):
            _post_json(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_body=False)

        raw_tools: list[Any] = []
        cursor: str | None = None
        seen: set[str] = set()
        while len(raw_tools) < _MAX_CATALOG_TOOLS and len(seen) < _MAX_CATALOG_PAGES:
            list_status, list_headers, list_raw = _post_json(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 2 + len(seen),
                    "method": "tools/list",
                    "params": {"cursor": cursor} if cursor else {},
                },
            )
            if list_status >= 400:
                raise ValueError(f"MCP tools/list failed (HTTP {list_status})")
            list_data = _parse_mcp_http_bytes(list_raw, list_headers.get("content-type", ""))
            if list_data.get("error"):
                code = (
                    (list_data["error"] or {}).get("code", "") if isinstance(list_data["error"], dict) else ""
                )
                raise ValueError(f"MCP tools/list returned JSON-RPC error{f' ({code})' if code else ''}")
            result = list_data.get("result") or {}
            raw_tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                break
            seen.add(cursor)
        out: list[dict[str, Any]] = []
        for item in raw_tools[:_MAX_CATALOG_TOOLS]:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            out.append(
                {
                    "name": str(item["name"])[:80],
                    "description": str(item.get("description") or "")[:240],
                }
            )
        return out


def _select_connectors_with_secret_meta(conn) -> list[dict]:
    return conn.execute(
        """
        select c.*,
               (s.secret_id is not null) as has_secret,
               coalesce(s.key_hint, '') as secret_hint
        from connector_config c
        left join encrypted_secret s on s.scope_kind = 'connector' and s.connector_id = c.server_id
        order by c.server_id
        """
    ).fetchall()
