"""Admin role grants, versioned platform configuration, runtime routing config, and MCP connector registry."""

from __future__ import annotations

import contextlib
import json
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
    _OPENROUTER_MODEL_ID_RE,
    _PROMPT_ROLES,
    _is_internal_system_caller,
    _require_active,
    _require_platform_admin,
    _require_platform_or_compliance,
    _validate_regex,
    connector_url_origin,
    has_role,
    is_cluster_internal_host,
    is_valid_server_id,
    latest_platform_config,
    principal_roles,
    resolve_connector_ips,
    validate_connector_url,
)
from .epochs import start_new_epoch
from .secrets_crypto import decrypt_connector_secret


class RoleGrantIn(BaseModel):
    principal_id: str
    role: Literal["platform_admin", "division_admin", "compliance_admin"]
    scope_id: str = "*"
    granted_by: str = "system"


class RoleRevokeIn(BaseModel):
    principal_id: str
    role: Literal["platform_admin", "division_admin", "compliance_admin"]
    scope_id: str = "*"
    revoked_by: str = "system"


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
    enabled: bool = True
    rollout_scope: Literal["global", "divisions", "spaces"] = "global"
    allowed_divisions: list[str] = Field(default_factory=list)
    allowed_spaces: list[str] = Field(default_factory=list)
    replay_safe_tools: list[str] = Field(default_factory=list)
    timeout_seconds: int = Field(default=30, ge=1, le=900)


class ConnectorRefreshIn(BaseModel):
    actor: str


_MAX_PROBE_BODY_BYTES = 262_144
_MAX_CATALOG_TOOLS = 200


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

        list_status, list_headers, list_raw = _post_json(
            client,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        if list_status >= 400:
            raise ValueError(f"MCP tools/list failed (HTTP {list_status})")
        list_data = _parse_mcp_http_bytes(list_raw, list_headers.get("content-type", ""))
        if list_data.get("error"):
            code = (list_data["error"] or {}).get("code", "") if isinstance(list_data["error"], dict) else ""
            raise ValueError(f"MCP tools/list returned JSON-RPC error{f' ({code})' if code else ''}")
        raw_tools = (list_data.get("result") or {}).get("tools") or []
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
               (s.server_id is not null) as has_secret,
               coalesce(s.key_hint, '') as secret_hint
        from connector_config c
        left join connector_secret s using (server_id)
        order by c.server_id
        """
    ).fetchall()


def build_platform_config_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/roles")
    def grant_role(body: RoleGrantIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.granted_by):
                _require_platform_or_compliance(conn, body.granted_by)
                if body.principal_id == body.granted_by:
                    raise HTTPException(403, "cannot grant admin roles to yourself")
                if body.role == "compliance_admin" and not has_role(
                    conn, body.granted_by, "compliance_admin"
                ):
                    raise HTTPException(403, "only compliance_admin may grant compliance_admin")
                if body.role == "platform_admin" and not has_role(
                    conn, body.granted_by, "platform_admin"
                ):
                    raise HTTPException(403, "only platform_admin may grant platform_admin")
            if body.role in ("platform_admin", "compliance_admin") and body.scope_id != "*":
                raise HTTPException(400, f"{body.role} scope_id must be '*'")
            if body.role == "division_admin":
                if body.scope_id == "*":
                    raise HTTPException(400, "division_admin requires an explicit division_id scope")
                if not conn.execute(
                    "select 1 from division where division_id = %s", (body.scope_id,)
                ).fetchone():
                    raise HTTPException(404, f"unknown division {body.scope_id!r}")
            # Global lock order (M3): lock spaces in ascending space_id order FIRST, then principal FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            target_p = conn.execute(
                "select principal_id, is_service, active from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if not target_p:
                raise HTTPException(404, "unknown principal")
            if target_p.get("is_service"):
                raise HTTPException(400, "service principals cannot hold admin roles")
            if not target_p.get("active", True):
                raise HTTPException(403, "cannot grant admin roles to an inactive principal")
            conn.execute(
                """insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, %s, %s)
                   on conflict (principal_id, role, scope_id) do nothing""",
                (body.principal_id, body.role, body.scope_id, body.granted_by),
            )
            if body.role == "compliance_admin":
                conn.execute(
                    "update principal set is_compliance = true where principal_id = %s", (body.principal_id,)
                )
        return {"ok": True}

    @router.delete("/v1/roles")
    def revoke_role(body: RoleRevokeIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.revoked_by):
                _require_platform_or_compliance(conn, body.revoked_by)
                if body.role == "compliance_admin" and not has_role(
                    conn, body.revoked_by, "compliance_admin"
                ):
                    raise HTTPException(403, "only compliance_admin may revoke compliance_admin")
                if body.role == "platform_admin" and not has_role(
                    conn, body.revoked_by, "platform_admin"
                ):
                    raise HTTPException(403, "only platform_admin may revoke platform_admin")
            # Global lock order (M3): lock spaces in ascending space_id order FIRST, then principal FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            conn.execute(
                "select 1 from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            conn.execute(
                "delete from principal_role where principal_id = %s and role = %s and scope_id = %s",
                (body.principal_id, body.role, body.scope_id),
            )
            # MEDIUM-4: Stamp entitlements_updated_at so replaying an older Entra JWT cannot re-grant the revoked role!
            conn.execute(
                "update principal set entitlements_updated_at = now() where principal_id = %s",
                (body.principal_id,),
            )
            if body.role == "compliance_admin":
                still = conn.execute(
                    "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                    (body.principal_id,),
                ).fetchone()
                if not still:
                    conn.execute(
                        "update principal set is_compliance = false where principal_id = %s",
                        (body.principal_id,),
                    )
        return {"ok": True}

    @router.get("/v1/roles/{principal_id}")
    def get_roles(principal_id: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            return principal_roles(conn, principal_id)

    @router.get("/v1/config/platform")
    def get_platform_config(_=ServiceCaller) -> dict:
        with db.tx() as conn:
            return latest_platform_config(conn)

    @router.get("/v1/config/platform/history")
    def platform_config_history(limit: int = 20, _=EdgeOrCoreCaller) -> list[dict]:
        return db.all("select * from platform_config order by version desc limit %s", max(1, min(limit, 100)))

    @router.post("/v1/config/platform")
    def update_platform_config(body: PlatformConfigIn, _=EdgeOrCoreCaller) -> dict:
        if body.export_deny_regex:
            _validate_regex(body.export_deny_regex, "export_deny_regex", max_len=500)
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
            _require_active(conn, body.actor)
            # Emergency kill-switches (`actions_frozen`, `disabled_servers`, `disabled_tools`, `export_deny_regex`)
            # may be tripped by platform_admin OR compliance_admin; model/runtime settings require platform_admin.
            is_plat = has_role(conn, body.actor, "platform_admin")
            is_comp = has_role(conn, body.actor, "compliance_admin")
            if not (is_plat or is_comp):
                raise HTTPException(403, "platform_admin or compliance_admin required")
            # One change at a time: each version starts from the one before, so two at once would undo each other.
            conn.execute("select pg_advisory_xact_lock(hashtext('conclave.platform_config'))")
            cur = latest_platform_config(conn)
            if body.base_version is not None and body.base_version != cur["version"]:
                raise HTTPException(409, "Someone else changed the platform settings. Reload to see them, then save again.")
            if not is_plat and any(
                x is not None
                for x in (
                    body.model_provider,
                    body.lead_model,
                    body.specialist_model,
                    body.max_task_runtime_seconds,
                    body.max_concurrent_tasks_per_room,
                    body.verification_floor,
                    body.system_prompts,
                )
            ):
                raise HTTPException(
                    403, "platform_admin role required for model, runtime, system-prompt and answer-checking settings"
                )
            if (
                body.default_label_mode == "per_person"
                and cur["default_label_mode"] == "strict"
                and not is_comp
            ):
                raise HTTPException(403, "only compliance_admin may relax platform default_label_mode")
            new_mode = (
                body.default_label_mode if body.default_label_mode is not None else cur["default_label_mode"]
            )
            eff_provider = (
                body.model_provider if body.model_provider is not None else cur.get("model_provider", "")
            )
            eff_lead = (body.lead_model if body.lead_model is not None else cur["lead_model"]).strip()
            eff_spec = (body.specialist_model if body.specialist_model is not None else cur["specialist_model"]).strip()
            # H5: Prevent silently carrying a Bedrock model ID (no '/') when switching to OpenRouter,
            # and reject malformed OpenRouter model IDs explicitly at save time.
            if eff_provider == "openrouter":
                if body.lead_model is None and eff_lead and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_lead):
                    eff_lead = ""
                if body.specialist_model is None and eff_spec and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_spec):
                    eff_spec = ""
                if eff_lead and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_lead):
                    raise HTTPException(
                        400,
                        f"invalid OpenRouter lead_model {eff_lead!r}: use 'provider/model' format (e.g. 'anthropic/claude-sonnet-4.5')",
                    )
                if eff_spec and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_spec):
                    raise HTTPException(
                        400,
                        f"invalid OpenRouter specialist_model {eff_spec!r}: use 'provider/model' format",
                    )
            eff_prompts: dict[str, str] = {
                k: v for k, v in dict(cur.get("system_prompts") or {}).items() if isinstance(v, str) and v.strip()
            }
            if body.system_prompts is not None:
                for role_key, text_val in body.system_prompts.items():
                    if text_val.strip():
                        eff_prompts[role_key] = text_val
                    else:
                        eff_prompts.pop(role_key, None)
            row = conn.execute(
                """
                insert into platform_config (
                  model_provider, lead_model, specialist_model, default_label_mode, max_task_runtime_seconds,
                  max_concurrent_tasks_per_room, actions_frozen, disabled_servers, disabled_tools,
                  export_deny_regex, verification_floor, system_prompts, changed_by, reason
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                returning *
                """,
                (
                    eff_provider,
                    eff_lead,
                    eff_spec,
                    new_mode,
                    body.max_task_runtime_seconds
                    if body.max_task_runtime_seconds is not None
                    else cur["max_task_runtime_seconds"],
                    body.max_concurrent_tasks_per_room
                    if body.max_concurrent_tasks_per_room is not None
                    else cur["max_concurrent_tasks_per_room"],
                    body.actions_frozen if body.actions_frozen is not None else cur["actions_frozen"],
                    body.disabled_servers if body.disabled_servers is not None else cur["disabled_servers"],
                    body.disabled_tools if body.disabled_tools is not None else cur["disabled_tools"],
                    body.export_deny_regex
                    if body.export_deny_regex is not None
                    else cur["export_deny_regex"],
                    body.verification_floor if body.verification_floor is not None else cur["verification_floor"],
                    json.dumps(eff_prompts),
                    body.actor,
                    body.reason,
                ),
            ).fetchone()
            # Tightening platform default_label_mode to strict immediately rotates all open epochs.
            if new_mode == "strict" and cur["default_label_mode"] != "strict":
                for sp in conn.execute("select * from space order by space_id for update").fetchall():
                    start_new_epoch(conn, sp, "revocation")
        return row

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
                conn.execute("select 1 from provider_secret where provider = 'openrouter'").fetchone()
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
            "export_deny_regex": pc["export_deny_regex"],
            "system_prompts": pc.get("system_prompts") or {},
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
                _require_platform_admin(conn, body.actor)
            prev = conn.execute(
                "select url, auth_type from connector_config where server_id = %s for update",
                (sid,),
            ).fetchone()
            # Prevent write-only secret exfiltration via URL repointing or auth_type switching (F5).
            if prev:
                origin_changed = bool(prev.get("url")) and connector_url_origin(prev["url"]) != connector_url_origin(clean_url)
                auth_left_bearer = prev.get("auth_type") == "bearer_secret" and eff_auth_type != "bearer_secret"
                auth_left_user_oauth = prev.get("auth_type") == "user_oauth" and eff_auth_type != "user_oauth"
                if origin_changed or auth_left_bearer:
                    deleted = conn.execute(
                        "delete from connector_secret where server_id = %s returning server_id",
                        (sid,),
                    ).fetchone()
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
                    deleted_users = conn.execute(
                        "delete from connector_user_secret where server_id = %s returning principal_id",
                        (sid,),
                    ).fetchall()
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
                  oauth_config, allow_shared_room_reads,
                  enabled, rollout_scope, allowed_divisions, allowed_spaces, replay_safe_tools,
                  timeout_seconds, catalog_version, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, 1, %s)
                on conflict (server_id) do update
                  set display_name = excluded.display_name,
                      url = excluded.url,
                      description = excluded.description,
                      instructions = excluded.instructions,
                      access_mode = excluded.access_mode,
                      auth_type = excluded.auth_type,
                      oauth_config = excluded.oauth_config,
                      allow_shared_room_reads = excluded.allow_shared_room_reads,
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
                select c.*, (s.server_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from connector_config c left join connector_secret s using (server_id)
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
            _require_platform_admin(conn, actor)
            cur = conn.execute("delete from connector_config where server_id = %s returning server_id", (server_id,)).fetchone()
            if not cur:
                raise HTTPException(404, f"unknown connector {server_id!r}")
        return {"deleted": True, "server_id": server_id}

    @router.post("/v1/connectors/{server_id}/refresh")
    def refresh_connector_catalog(server_id: str, body: ConnectorRefreshIn, _=EdgeOrCoreCaller) -> dict:
        """Probe the connector's MCP endpoint via a pinned IP, refresh its cached tool catalog, and bump catalog_version."""
        with db.tx() as conn:
            _require_platform_admin(conn, body.actor)
            cc = conn.execute("select * from connector_config where server_id = %s", (server_id,)).fetchone()
            if not cc:
                raise HTTPException(404, f"unknown connector {server_id!r}")
            url = (cc.get("url") or "").strip()
            if not url:
                raise HTTPException(400, f"connector {server_id!r} has no endpoint URL configured")
            url = validate_connector_url(url, resolve_dns=False)
            auth_header: str | None = None
            if cc.get("auth_type") == "bearer_secret":
                sec = conn.execute(
                    "select ciphertext, nonce from connector_secret where server_id = %s", (server_id,)
                ).fetchone()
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
