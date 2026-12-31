from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.connector_urls import (
    connector_url_origin,
    is_cluster_internal_host,
    is_valid_server_id,
    resolve_connector_ips,
    validate_connector_url,
)
from session_svc.config.platform.connector_probe import _probe_mcp_tools, _select_connectors_with_secret_meta
from session_svc.config.platform.schemas import ConnectorIn, ConnectorRefreshIn
from session_svc.config.roles import _is_internal_system_caller
from session_svc.config.secrets.encryption_by_kind import decrypt_connector_secret
from session_svc.config.secrets.store import drop_secret, load_secret
from session_svc.config.tool_policy import _NEVER_REPLAY_SAFE


def add_connectors_routes(router: APIRouter, db: Database) -> None:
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
        if body.auth_type is not None:
            eff_auth_type = body.auth_type
        else:
            host = (urlparse(clean_url).hostname or "").strip().lower().rstrip(".") if clean_url else ""
            eff_auth_type = (
                "broker_jwt" if (sid in _BUILTIN_MCP_SERVERS or is_cluster_internal_host(host)) else "none"
            )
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
                from session_svc.features.evaluation import is_feature_enabled

                if not is_feature_enabled(conn, "custom_connectors", body.actor):
                    raise HTTPException(403, "Custom MCP connectors are disabled by feature flag policy.")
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
            if prev:
                origin_changed = bool(prev.get("url")) and connector_url_origin(
                    prev["url"]
                ) != connector_url_origin(clean_url)
                auth_left_bearer = (
                    prev.get("auth_type") == "bearer_secret" and eff_auth_type != "bearer_secret"
                )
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
            cur = conn.execute(
                "delete from connector_config where server_id = %s returning server_id", (server_id,)
            ).fetchone()
            if not cur:
                raise HTTPException(404, f"unknown connector {server_id!r}")
        return {"deleted": True, "server_id": server_id}

    @router.post("/v1/connectors/{server_id}/refresh")
    def refresh_connector_catalog(server_id: str, body: ConnectorRefreshIn, _=EdgeOrCoreCaller) -> dict:
        """Probe the connector's MCP endpoint via a pinned IP, refresh its cached tool catalog, and bump catalog_version."""
        with db.tx() as conn:
            require_permission(conn, body.actor, "connectors.manage")
            if server_id not in _BUILTIN_MCP_SERVERS:
                from session_svc.features.evaluation import is_feature_enabled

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
            error_text = (
                str(exc)[:240]
                if isinstance(exc, (ValueError, TypeError, TimeoutError))
                else f"MCP probe error ({type(exc).__name__})"
            )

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
