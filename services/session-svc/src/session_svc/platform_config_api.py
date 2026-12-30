"""Admin role grants, versioned platform configuration, runtime routing config, and MCP connector registry."""

from __future__ import annotations

import contextlib
import json
import re
import time
from typing import Any, Literal
from urllib.parse import urlparse, urlunparse

import httpx
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import (
    _BUILTIN_MCP_SERVERS,
    _MAX_SYSTEM_PROMPT_CHARS,
    _NEVER_REPLAY_SAFE,
    _PROMPT_ROLES,
    _is_internal_system_caller,
    _validate_regex,
    append_platform_config,
    connector_url_origin,
    is_cluster_internal_host,
    is_valid_server_id,
    latest_platform_config,
    lock_platform_config,
    platform_settings_view,
    resolve_connector_ips,
    validate_connector_url,
)
from .epochs import start_new_epoch
from .features import globally_disabled_feature_tools
from .model_pool import (
    EnabledModelIn,
    carried_defaults,
    check_defaults,
    merge_pools,
    runtime_models,
)
from .permissions import require_permission
from .secrets_crypto import decrypt_connector_secret, drop_secret, load_secret

# Who may change what in the platform settings: `models.manage` and `safety.pause`.
_MODEL_SETTINGS = frozenset(
    {
        "model_provider",
        "lead_model",
        "specialist_model",
        "max_task_runtime_seconds",
        "max_concurrent_tasks_per_room",
        "verification_floor",
        "system_prompts",
        "model_pools",
        "max_subagent_turns",
        "max_concurrent_subagents",
        "lead_thinking_level",
        "subagent_thinking_level",
    }
)
_SAFETY_SETTINGS = frozenset(
    {"actions_frozen", "disabled_servers", "disabled_tools", "export_deny_regex", "default_label_mode"}
)


ThinkingLevel = Literal["off", "minimal", "low", "medium", "high", "xhigh", "max"]


class PlatformConfigIn(BaseModel):
    actor: str
    reason: str = Field(min_length=3, max_length=500)
    model_provider: Literal["", "scripted", "bedrock", "openrouter"] | None = None
    lead_model: str | None = None
    specialist_model: str | None = None
    default_label_mode: Literal["per_person", "strict"] | None = None
    max_task_runtime_seconds: int | None = Field(default=None, ge=30, le=14400)
    max_concurrent_tasks_per_room: int | None = Field(default=None, ge=1, le=50)
    actions_frozen: bool | None = None
    disabled_servers: list[str] | None = None
    disabled_tools: list[str] | None = None
    export_deny_regex: str | None = None
    verification_floor: Literal["off", "on", "required"] | None = None
    system_prompts: dict[str, str] | None = None
    # Whole lists, for the providers named. The scripted demo's single model is fixed.
    model_pools: dict[Literal["openrouter", "bedrock"], list[EnabledModelIn]] | None = None
    max_subagent_turns: int | None = Field(default=None, ge=5, le=80)
    max_concurrent_subagents: int | None = Field(default=None, ge=1, le=10)
    lead_thinking_level: ThinkingLevel | None = None
    subagent_thinking_level: ThinkingLevel | None = None
    unrestricted_sensitivity_labels: list[str] | None = Field(default=None, max_length=100)
    base_version: int | None = None  # the version the form was filled from


class ConnectorIn(BaseModel):
    actor: str
    server_id: str
    display_name: str
    url: str = ""
    description: str = Field(default="", max_length=500)
    instructions: str = Field(default="", max_length=4000)
    access_mode: Literal["read_only", "read_write"] = "read_only"
    auth_type: Literal["broker_jwt", "bearer_secret", "user_oauth", "none"] | None = None
    oauth_config: dict[str, Any] = Field(default_factory=dict)
    allow_shared_room_reads: bool = False
    label_groups: list[str] | None = Field(default=None, max_length=50)
    is_public_data: bool | None = None
    read_only_tools: list[str] | None = Field(default=None, max_length=200)
    enabled: bool = True
    rollout_scope: Literal["global", "divisions", "spaces"] = "global"
    allowed_divisions: list[str] = Field(default_factory=list)
    allowed_spaces: list[str] = Field(default_factory=list)
    replay_safe_tools: list[str] = Field(default_factory=list)
    timeout_seconds: int = Field(default=30, ge=1, le=900)


class ConnectorRefreshIn(BaseModel):
    actor: str


_MAX_PROBE_BODY_BYTES = 262_144
# As many as the agents take from one server (conclave-agents, mcp.ts), so an admin sees what they get.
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
    extensions: dict[str, Any] = {"sni_hostname": host.encode("ascii", errors="ignore")} if parsed.scheme == "https" else {}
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

    def _post_json(client: httpx.Client, payload: dict[str, Any], *, expect_body: bool = True) -> tuple[int, dict[str, str], bytes]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("MCP server probe timed out")
        req = client.build_request("POST", pinned_url, headers=headers, json=payload, extensions=extensions)
        with client.stream(req.method, req.url, headers=req.headers, content=req.content, extensions=extensions) as resp:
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

        # A server may list its tools in pages. The deadline above holds for all of them together.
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
                code = (list_data["error"] or {}).get("code", "") if isinstance(list_data["error"], dict) else ""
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


_STALE = "Someone else changed the platform settings. Reload to see them, then save again."


def _stored(name: str, row: dict) -> Any:
    """The setting ``name`` of a version, in the form a save would write it."""
    if name == "model_pools":
        return merge_pools(row["model_pools"], None)
    if name == "system_prompts":
        return {k: v for k, v in dict(row.get("system_prompts") or {}).items() if isinstance(v, str) and v.strip()}
    return row.get(name)


def _as_saved(name: str, row: dict, new: Any) -> Any:
    """What the setting ``name`` would be after ``new`` is saved on top of ``row``. Two settings are sent in part."""
    if name == "model_pools":
        return merge_pools(row["model_pools"], new)
    if name == "system_prompts":
        kept = _stored(name, row)
        for role, text in new.items():
            if text.strip():
                kept[role] = text
            else:
                kept.pop(role, None)
        return kept
    return new.strip() if name in ("lead_model", "specialist_model") else new


def _settle_stale_form(conn, body: PlatformConfigIn, cur: dict) -> None:
    """The form was filled in from an older version than ``cur``. That alone is no conflict any more: the versions in
    between may be about something this page doesn't show at all (the firm's spending cap, how long closed rooms are
    kept, the private-room policy), or about a setting the form left alone.

    Setting by setting: what the form left as it found it keeps the newer value, so a stale form never undoes somebody
    else's change. What the form changed is saved. Only a setting that both changed, to different values, is a
    conflict (409).
    """
    base = conn.execute("select * from platform_config where version = %s", (body.base_version,)).fetchone()
    if not base:
        raise HTTPException(409, _STALE)
    for name in (*_MODEL_SETTINGS, *_SAFETY_SETTINGS):
        new = getattr(body, name)
        if new is None:
            continue
        was, now = _stored(name, base), _stored(name, cur)
        if now == was:
            continue  # nobody else touched it
        if _as_saved(name, base, new) == was:
            setattr(body, name, None)  # left as it was in the form: the newer value stays
        elif _as_saved(name, cur, new) != now:
            raise HTTPException(409, _STALE)


def build_platform_config_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/config/platform")
    def get_platform_config(_=ServiceCaller) -> dict:
        with db.tx() as conn:
            return platform_settings_view(latest_platform_config(conn))

    @router.get("/v1/config/platform/history")
    def platform_config_history(limit: int = 20, _=EdgeOrCoreCaller) -> list[dict]:
        rows = db.all("select * from platform_config order by version desc limit %s", max(1, min(limit, 100)))
        return [platform_settings_view(r) for r in rows]

    @router.post("/v1/config/platform")
    def update_platform_config(body: PlatformConfigIn, _=EdgeOrCoreCaller) -> dict:
        if body.export_deny_regex is not None:
            body.export_deny_regex = body.export_deny_regex.strip()  # as it is when used
        if body.export_deny_regex:
            _validate_regex(body.export_deny_regex, "export_deny_regex", max_len=500)
            if re.search(body.export_deny_regex, ""):
                raise HTTPException(400, "this export pattern matches every text, so it would stop every export")
        if body.system_prompts is not None:
            for role_key, text_val in body.system_prompts.items():
                if role_key not in _PROMPT_ROLES:
                    raise HTTPException(
                        400,
                        f"unknown agent role {role_key!r} in system_prompts (allowed: {', '.join(sorted(_PROMPT_ROLES))})",
                    )
                if len(text_val) > _MAX_SYSTEM_PROMPT_CHARS:
                    raise HTTPException(
                        400,
                        f"system_prompts[{role_key!r}] exceeds maximum length ({_MAX_SYSTEM_PROMPT_CHARS} characters)",
                    )
        with db.tx() as conn:
            require_permission(conn, body.actor, "models.manage", "safety.pause")
            lock_platform_config(conn)
            cur = latest_platform_config(conn)
            if body.base_version is not None and body.base_version != cur["version"]:
                _settle_stale_form(conn, body, cur)
            changed = {
                name
                for name in (*_MODEL_SETTINGS, *_SAFETY_SETTINGS)
                if (new := getattr(body, name)) is not None and new != cur.get(name)
            }
            if changed & _MODEL_SETTINGS:
                require_permission(conn, body.actor, "models.manage")
            relaxes = body.default_label_mode == "per_person" and cur["default_label_mode"] == "strict"
            if relaxes:
                require_permission(conn, body.actor, "sharing.relax")
            if changed & _SAFETY_SETTINGS - ({"default_label_mode"} if relaxes else set()):
                require_permission(conn, body.actor, "safety.pause")
            new_mode = (
                body.default_label_mode if body.default_label_mode is not None else cur["default_label_mode"]
            )
            eff_provider = (
                body.model_provider if body.model_provider is not None else cur.get("model_provider", "")
            )
            eff_lead = (body.lead_model if body.lead_model is not None else cur["lead_model"]).strip()
            eff_spec = (body.specialist_model if body.specialist_model is not None else cur["specialist_model"]).strip()
            eff_pools = merge_pools(cur["model_pools"], body.model_pools)
            # H5: Never carry one provider's model over to another when an admin switches without naming a new one.
            if eff_provider != cur.get("model_provider", ""):
                kept_lead, kept_spec = carried_defaults(eff_provider, eff_pools, eff_lead, eff_spec)
                eff_lead = kept_lead if body.lead_model is None else eff_lead
                eff_spec = kept_spec if body.specialist_model is None else eff_spec
            # Checked only when one of these changes, so an older install's settings never get in the way of a freeze.
            if changed & {"model_provider", "lead_model", "specialist_model", "model_pools"}:
                check_defaults(eff_provider, eff_pools, eff_lead, eff_spec)
            eff_prompts: dict[str, str] = {
                k: v for k, v in dict(cur.get("system_prompts") or {}).items() if isinstance(v, str) and v.strip()
            }
            if body.system_prompts is not None:
                for role_key, text_val in body.system_prompts.items():
                    if text_val.strip():
                        eff_prompts[role_key] = text_val
                    else:
                        eff_prompts.pop(role_key, None)
            # Everything this page doesn't own (how long closed rooms are kept, the private-room policy, the firm's
            # spending cap) is carried over as it is.
            row = append_platform_config(
                conn,
                {
                    "model_provider": eff_provider,
                    "lead_model": eff_lead,
                    "specialist_model": eff_spec,
                    "default_label_mode": new_mode,
                    "max_task_runtime_seconds": body.max_task_runtime_seconds
                    if body.max_task_runtime_seconds is not None
                    else cur["max_task_runtime_seconds"],
                    "max_concurrent_tasks_per_room": body.max_concurrent_tasks_per_room
                    if body.max_concurrent_tasks_per_room is not None
                    else cur["max_concurrent_tasks_per_room"],
                    "actions_frozen": body.actions_frozen if body.actions_frozen is not None else cur["actions_frozen"],
                    "disabled_servers": body.disabled_servers
                    if body.disabled_servers is not None
                    else cur["disabled_servers"],
                    "disabled_tools": body.disabled_tools if body.disabled_tools is not None else cur["disabled_tools"],
                    "export_deny_regex": body.export_deny_regex
                    if body.export_deny_regex is not None
                    else cur["export_deny_regex"],
                    "verification_floor": body.verification_floor
                    if body.verification_floor is not None
                    else cur["verification_floor"],
                    "system_prompts": eff_prompts,
                    "model_pools": eff_pools,
                    "max_subagent_turns": body.max_subagent_turns
                    if body.max_subagent_turns is not None
                    else cur["max_subagent_turns"],
                    "max_concurrent_subagents": body.max_concurrent_subagents
                    if body.max_concurrent_subagents is not None
                    else cur["max_concurrent_subagents"],
                    "lead_thinking_level": body.lead_thinking_level or cur["lead_thinking_level"],
                    "subagent_thinking_level": body.subagent_thinking_level or cur["subagent_thinking_level"],
                    "unrestricted_sensitivity_labels": sorted(
                        {s.strip() for s in body.unrestricted_sensitivity_labels if s and s.strip()}
                    )
                    if body.unrestricted_sensitivity_labels is not None
                    else list(cur.get("unrestricted_sensitivity_labels") or []),
                },
                changed_by=body.actor,
                reason=body.reason,
            )
            # Tightening platform default_label_mode to strict immediately rotates all open epochs.
            if new_mode == "strict" and cur["default_label_mode"] != "strict":
                bad_priv = conn.execute(
                    """select space_id from space
                       where kind = 'private' and archived_at is null
                         and jsonb_array_length(admission) > 1"""
                ).fetchall()
                if bad_priv:
                    raise HTTPException(
                        409,
                        "cannot tighten platform to strict mode while private rooms with multiple admission alternatives exist",
                    )
                for sp in conn.execute("select * from space order by space_id for update").fetchall():
                    start_new_epoch(conn, sp, "revocation")
        return platform_settings_view(row)

    @router.get("/v1/config/runtime")
    def runtime_config(_=ServiceCaller) -> dict:
        """Read-only runtime config snapshot consumed by conclave-agents, conclave-data, and conclave-sandbox (no secrets)."""
        with db.tx() as conn:
            pc = latest_platform_config(conn)
            connectors_raw = _select_connectors_with_secret_meta(conn)
            replay_safe = sorted(
                {
                    (t if "." in t else f"{c['server_id']}.{t}")
                    for c in connectors_raw
                    for t in (c["replay_safe_tools"] or [])
                    if not t.startswith("actions.") and t not in _NEVER_REPLAY_SAFE
                }
            )
            # Strip secret_hint and catalog_tools from runtime config so data/sandbox never see hints or bulky schemas (F13, F14).
            connectors = [
                {k: v for k, v in c.items() if k not in ("secret_hint", "catalog_tools")}
                for c in connectors_raw
            ]
            has_openrouter = (
                load_secret(conn, "provider", provider="openrouter")
                is not None
            )
            div_rows = conn.execute(
                "select division_id, token_budget_per_task from division"
            ).fetchall()
            division_budgets = {
                r["division_id"]: int(r["token_budget_per_task"])
                for r in div_rows
                if r.get("token_budget_per_task")
            }
            disabled_feature_tools = globally_disabled_feature_tools(conn)
        return {
            "version": pc["version"],
            "model_provider": pc.get("model_provider", ""),
            "lead_model": pc["lead_model"],
            "specialist_model": pc["specialist_model"],
            "openrouter_secret_stored": has_openrouter,
            "max_task_runtime_seconds": pc["max_task_runtime_seconds"],
            "actions_frozen": pc["actions_frozen"],
            "disabled_servers": pc["disabled_servers"],
            "disabled_tools": pc["disabled_tools"],
            "disabled_feature_tools": disabled_feature_tools,
            "export_deny_regex": pc["export_deny_regex"],
            "system_prompts": pc.get("system_prompts") or {},
            "enabled_models": runtime_models(pc),
            # Every provider's list: with no provider chosen, only the agents service knows which one it runs on.
            "model_pools": pc["model_pools"],
            "max_subagent_turns": pc["max_subagent_turns"],
            "max_concurrent_subagents": pc["max_concurrent_subagents"],
            "lead_thinking_level": pc["lead_thinking_level"],
            "subagent_thinking_level": pc["subagent_thinking_level"],
            "connectors": connectors,
            "replay_safe_tools": replay_safe,
            "division_budgets": division_budgets,
        }

    # ------------------------------------------------------------ connector registry

    @router.get("/v1/connectors")
    def list_connectors(_=ServiceCaller) -> list[dict]:
        with db.tx() as conn:
            return _select_connectors_with_secret_meta(conn)

    @router.post("/v1/connectors")
    def upsert_connector(body: ConnectorIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        sid = body.server_id.strip().lower()
        if not is_valid_server_id(sid):
            raise HTTPException(
                400,
                f"invalid server_id {body.server_id!r}: use 2-24 lowercase letters, digits, '-' or '_' (no '__'), and avoid built-in namespaces",
            )
        clean_url = validate_connector_url(body.url)
        # Safe default auth_type (F5): never send Conclave's internal broker JWT to an external host unless explicitly requested.
        if body.auth_type is not None:
            eff_auth_type = body.auth_type
        else:
            host = (urlparse(clean_url).hostname or "").strip().lower().rstrip(".") if clean_url else ""
            eff_auth_type = "broker_jwt" if (sid in _BUILTIN_MCP_SERVERS or is_cluster_internal_host(host)) else "none"
        # Never allow external action or mutating sandbox tools to be marked replay-safe.
        clean_replay: list[str] = []
        for raw_t in body.replay_safe_tools:
            t = raw_t.strip()
            if not t:
                continue
            full_t = t if "." in t else f"{sid}.{t}"
            if full_t.startswith("actions.") or full_t in _NEVER_REPLAY_SAFE or sid == "actions":
                raise HTTPException(400, f"tool {t!r} cannot be marked replay_safe")
            if full_t not in clean_replay:
                clean_replay.append(full_t)
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.actor):
                require_permission(conn, body.actor, "connectors.manage")
            prev = conn.execute(
                """select url, auth_type, label_groups, is_public_data, read_only_tools
                   from connector_config where server_id = %s for update""",
                (sid,),
            ).fetchone()
            if (
                not _is_internal_system_caller(caller, body.actor)
                and sid not in _BUILTIN_MCP_SERVERS
                and (prev is None or body.enabled is not False)
            ):
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "custom_connectors", body.actor):
                    raise HTTPException(403, "Custom MCP connectors are disabled by feature flag policy.")
            # P2-C4: Preserve existing classification & read_only_tools when omitted on edit (e.g. toggling enabled).
            if body.label_groups is not None:
                clean_label_groups = sorted({g.strip() for g in body.label_groups if g and g.strip()})
            else:
                clean_label_groups = list(prev.get("label_groups") or []) if prev else []
            if body.is_public_data is not None:
                eff_is_public = bool(body.is_public_data)
            else:
                eff_is_public = bool(prev.get("is_public_data")) if prev else False
            if body.read_only_tools is not None:
                clean_ro_tools: list[str] = []
                for raw_rt in body.read_only_tools:
                    rt = raw_rt.strip()
                    if not rt:
                        continue
                    if "*" in rt or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", rt):
                        raise HTTPException(400, f"invalid read_only_tools entry {raw_rt!r} (no wildcards)")
                    leaf = rt.split(".", 1)[-1] if rt.startswith(f"{sid}.") else rt
                    if "." in leaf:
                        raise HTTPException(400, f"read_only_tools entry {raw_rt!r} must belong to {sid!r}")
                    if leaf not in clean_ro_tools:
                        clean_ro_tools.append(leaf)
            else:
                clean_ro_tools = list(prev.get("read_only_tools") or []) if prev else []

            if clean_label_groups and eff_is_public:
                raise HTTPException(400, "connector cannot set both label_groups and is_public_data=true")
            # P2-C4 / P2-N11: Every non-OAuth custom connector (bearer_secret, broker_jwt, none) MUST declare
            # either label_groups OR is_public_data=true — never silently treated as public!
            if (
                sid not in _BUILTIN_MCP_SERVERS
                and eff_auth_type != "user_oauth"
                and not clean_label_groups
                and not eff_is_public
            ):
                raise HTTPException(
                    400,
                    "custom non-OAuth connectors must set either label_groups or is_public_data=true",
                )
            # P2-C1: Shared-room user_oauth connectors must be read_only with an explicit admin read_only_tools allowlist!
            if eff_auth_type == "user_oauth" and body.allow_shared_room_reads:
                if body.access_mode != "read_only":
                    raise HTTPException(
                        400,
                        "user_oauth connectors with allow_shared_room_reads must use access_mode='read_only'",
                    )
                if not clean_ro_tools:
                    raise HTTPException(
                        400,
                        "user_oauth connectors with allow_shared_room_reads require an explicit read_only_tools allowlist",
                    )
            if clean_label_groups:
                known_g = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (clean_label_groups,)
                    ).fetchall()
                }
                missing_g = sorted(set(clean_label_groups) - known_g)
                if missing_g:
                    raise HTTPException(400, "unknown group in label_groups")
            # Prevent write-only secret exfiltration via URL repointing or auth_type switching (F5).
            if prev:
                origin_changed = bool(prev.get("url")) and connector_url_origin(prev["url"]) != connector_url_origin(clean_url)
                auth_left_bearer = prev.get("auth_type") == "bearer_secret" and eff_auth_type != "bearer_secret"
                auth_left_user_oauth = prev.get("auth_type") == "user_oauth" and eff_auth_type != "user_oauth"
                if origin_changed or auth_left_bearer:
                    deleted = drop_secret(conn, "connector", connector_id=sid)
                    if deleted:
                        conn.execute(
                            """
                            insert into audit_event (stream, record_id, op, record)
                            values ('connector_secret', %s, 'revoke_on_repoint', %s)
                            """,
                            (
                                sid,
                                json.dumps(
                                    {
                                        "server_id": sid,
                                        "actor": body.actor,
                                        "reason": "origin_changed" if origin_changed else "auth_type_changed",
                                    }
                                ),
                            ),
                        )
                if origin_changed or auth_left_user_oauth:
                    deleted_users = drop_secret(conn, "connector_user", connector_id=sid)
                    if deleted_users:
                        conn.execute(
                            """
                            insert into audit_event (stream, record_id, op, record)
                            values ('connector_user_secret', %s, 'revoke_on_repoint', %s)
                            """,
                            (
                                sid,
                                json.dumps(
                                    {
                                        "server_id": sid,
                                        "actor": body.actor,
                                        "revoked_count": len(deleted_users),
                                        "reason": "origin_changed" if origin_changed else "auth_type_changed",
                                    }
                                ),
                            ),
                        )
            # Validate oauth_config stays compact and free of embedded secrets.
            clean_oauth: dict[str, Any] = {}
            for k in ("provider_name", "scopes", "docs_url", "authorize_url"):
                if k in (body.oauth_config or {}):
                    v = body.oauth_config[k]
                    if isinstance(v, str):
                        clean_oauth[k] = v.strip()[:400]
                    elif isinstance(v, list) and k == "scopes":
                        clean_oauth[k] = [str(x).strip()[:80] for x in v[:20] if str(x).strip()]
            conn.execute(
                """
                insert into connector_config (
                  server_id, display_name, url, description, instructions, access_mode, auth_type,
                  oauth_config, allow_shared_room_reads, label_groups, is_public_data, read_only_tools,
                  enabled, rollout_scope, allowed_divisions, allowed_spaces, replay_safe_tools,
                  timeout_seconds, catalog_version, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s)
                on conflict (server_id) do update
                  set display_name = excluded.display_name,
                      url = excluded.url,
                      description = excluded.description,
                      instructions = excluded.instructions,
                      access_mode = excluded.access_mode,
                      auth_type = excluded.auth_type,
                      oauth_config = excluded.oauth_config,
                      allow_shared_room_reads = excluded.allow_shared_room_reads,
                      label_groups = excluded.label_groups,
                      is_public_data = excluded.is_public_data,
                      read_only_tools = excluded.read_only_tools,
                      enabled = excluded.enabled,
                      rollout_scope = excluded.rollout_scope,
                      allowed_divisions = excluded.allowed_divisions,
                      allowed_spaces = excluded.allowed_spaces,
                      replay_safe_tools = excluded.replay_safe_tools,
                      timeout_seconds = excluded.timeout_seconds,
                      catalog_version = connector_config.catalog_version + 1,
                      updated_by = excluded.updated_by,
                      updated_at = now()
                """,
                (
                    sid,
                    body.display_name.strip() or sid,
                    clean_url,
                    body.description.strip(),
                    body.instructions.strip(),
                    body.access_mode,
                    eff_auth_type,
                    json.dumps(clean_oauth),
                    bool(body.allow_shared_room_reads),
                    clean_label_groups,
                    eff_is_public,
                    clean_ro_tools,
                    body.enabled,
                    body.rollout_scope,
                    body.allowed_divisions,
                    body.allowed_spaces,
                    clean_replay,
                    body.timeout_seconds,
                    body.actor,
                ),
            )
            row = conn.execute(
                """
                select c.*, (s.secret_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from connector_config c
                left join encrypted_secret s on s.scope_kind = 'connector' and s.connector_id = c.server_id
                where c.server_id = %s
                """,
                (sid,),
            ).fetchone()
        return row

    @router.delete("/v1/connectors/{server_id}")
    def delete_connector(server_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        if server_id in _BUILTIN_MCP_SERVERS:
            raise HTTPException(
                400,
                f"built-in connector {server_id!r} cannot be deleted; disable it instead",
            )
        with db.tx() as conn:
            require_permission(conn, actor, "connectors.manage")
            cur = conn.execute("delete from connector_config where server_id = %s returning server_id", (server_id,)).fetchone()
            if not cur:
                raise HTTPException(404, f"unknown connector {server_id!r}")
        return {"deleted": True, "server_id": server_id}

    @router.post("/v1/connectors/{server_id}/refresh")
    def refresh_connector_catalog(server_id: str, body: ConnectorRefreshIn, _=EdgeOrCoreCaller) -> dict:
        """Probe the connector's MCP endpoint via a pinned IP, refresh its cached tool catalog, and bump catalog_version."""
        with db.tx() as conn:
            require_permission(conn, body.actor, "connectors.manage")
            if server_id not in _BUILTIN_MCP_SERVERS:
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "custom_connectors", body.actor):
                    raise HTTPException(403, "Custom MCP connectors are disabled by feature flag policy.")
            cc = conn.execute("select * from connector_config where server_id = %s", (server_id,)).fetchone()
            if not cc:
                raise HTTPException(404, f"unknown connector {server_id!r}")
            url = (cc.get("url") or "").strip()
            if not url:
                raise HTTPException(400, f"connector {server_id!r} has no endpoint URL configured")
            url = validate_connector_url(url, resolve_dns=False)
            auth_header: str | None = None
            if cc.get("auth_type") == "bearer_secret":
                sec = load_secret(conn, "connector", connector_id=server_id)
                if not sec:
                    raise HTTPException(
                        400,
                        f"connector {server_id!r} uses bearer_secret authentication but no secret is stored",
                    )
                auth_header = f"Bearer {decrypt_connector_secret(server_id, sec['ciphertext'], sec['nonce'])}"
            timeout_seconds = int(cc.get("timeout_seconds") or 30)

        # Perform DNS resolution + pinned-IP HTTP probe OUTSIDE any database transaction (F6, F14).
        _host, _port, ips = resolve_connector_ips(url)
        try:
            tools = _probe_mcp_tools(
                url,
                pinned_ip=ips[0],
                auth_header=auth_header,
                timeout_seconds=timeout_seconds,
            )
            error_text = ""
        except (httpx.HTTPError, ValueError, TypeError, TimeoutError, OSError) as exc:
            tools = None
            error_text = str(exc)[:240] if isinstance(exc, (ValueError, TypeError, TimeoutError)) else f"MCP probe error ({type(exc).__name__})"

        with db.tx() as conn:
            if tools is not None:
                row = conn.execute(
                    """
                    update connector_config
                    set catalog_tools = %s::jsonb,
                        catalog_version = catalog_version + 1,
                        catalog_synced_at = now(),
                        catalog_error = '',
                        updated_at = now()
                    where server_id = %s
                    returning server_id, catalog_version, catalog_tools, catalog_synced_at, catalog_error
                    """,
                    (json.dumps(tools), server_id),
                ).fetchone()
                if not row:
                    raise HTTPException(404, f"connector {server_id!r} was deleted during refresh")
                return {
                    "ok": True,
                    "server_id": row["server_id"],
                    "catalog_version": row["catalog_version"],
                    "tools": row["catalog_tools"],
                    "catalog_synced_at": row["catalog_synced_at"],
                    "error": "",
                }
            row = conn.execute(
                """
                update connector_config
                set catalog_error = %s,
                    updated_at = now()
                where server_id = %s
                returning server_id, catalog_version, catalog_tools, catalog_synced_at, catalog_error
                """,
                (error_text, server_id),
            ).fetchone()
            if not row:
                raise HTTPException(404, f"connector {server_id!r} was deleted during refresh")
            return {
                "ok": False,
                "server_id": row["server_id"],
                "catalog_version": row["catalog_version"],
                "tools": row["catalog_tools"] or [],
                "catalog_synced_at": row["catalog_synced_at"],
                "error": error_text,
            }

    return router
