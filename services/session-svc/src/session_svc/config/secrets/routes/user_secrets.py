from __future__ import annotations

import json
from datetime import UTC, datetime

from conclave_db import Database
from conclave_labels import Label, Mode, label_set_readable
from conclave_policy import effective_label_mode, intern_label
from conclave_service import EdgeOrCoreCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.connector_urls import connector_permits_space
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.secrets.encryption import _AGENTS_WORKER_OR_CORE, _mask_secret_hint
from session_svc.config.secrets.encryption_by_kind import (
    decrypt_connector_user_secret,
    encrypt_connector_user_secret,
)
from session_svc.config.secrets.schemas import ConnectorUserSecretIn
from session_svc.config.secrets.store import drop_secret, load_secret, store_secret
from session_svc.spaces.epochs import epoch_info


def add_user_secrets_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/principals/{principal_id}/connector-connections")
    def list_user_connector_connections(principal_id: str, _=EdgeOrCoreCaller) -> list[dict]:
        """List enabled user_oauth connectors and whether this active human principal has a connected token."""
        with db.tx() as conn:
            require_active_principal(conn, principal_id)
            my_spaces = {
                r["space_id"]
                for r in conn.execute(
                    "select space_id from space_member where principal_id = %s", (principal_id,)
                ).fetchall()
            }
            my_groups = {
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s", (principal_id,)
                ).fetchall()
            }
            my_divs = {
                r["division_id"]
                for r in conn.execute("select division_id, group_ids from division").fetchall()
                if set(r["group_ids"] or []) & my_groups
            }
            rows = conn.execute(
                """
                select c.server_id, c.display_name, c.description, c.access_mode,
                       c.oauth_config, c.allow_shared_room_reads, c.enabled,
                       c.rollout_scope, c.allowed_divisions, c.allowed_spaces,
                       (u.principal_id is not null) as connected,
                       coalesce(u.key_hint, '') as key_hint,
                       u.expires_at,
                       u.updated_at as connected_at
                from connector_config c
                left join encrypted_secret u
                  on u.scope_kind = 'connector_user' and u.connector_id = c.server_id and u.principal_id = %s
                where c.auth_type = 'user_oauth' and c.enabled = true
                order by c.display_name, c.server_id
                """,
                (principal_id,),
            ).fetchall()
        now = datetime.now(UTC)
        out: list[dict] = []
        for r in rows:
            scope = r.get("rollout_scope") or "global"
            out_of_scope = (
                scope == "divisions" and not (set(r.get("allowed_divisions") or []) & my_divs)
            ) or (scope == "spaces" and not (set(r.get("allowed_spaces") or []) & my_spaces))
            if out_of_scope and not r["connected"]:
                continue
            exp = r.get("expires_at")
            expired = bool(exp is not None and exp <= now)
            out.append(
                {
                    k: v
                    for k, v in r.items()
                    if k not in ("rollout_scope", "allowed_divisions", "allowed_spaces")
                }
                | {"expired": expired}
            )
        return out

    @router.put("/v1/connectors/{server_id}/user-secret")
    def put_connector_user_secret(server_id: str, body: ConnectorUserSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Store an AES-256-GCM encrypted per-user OAuth/API token for a user_oauth connector (write-only)."""
        cleaned = body.token.strip()
        if len(cleaned) < 4 or any(ord(c) < 32 or c in "\r\n" for c in cleaned):
            raise HTTPException(400, "token must be at least 4 printable characters without line breaks")
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            if server_id not in _BUILTIN_MCP_SERVERS:
                from session_svc.features.evaluation import is_feature_enabled

                if not is_feature_enabled(conn, "custom_connectors", body.actor):
                    raise HTTPException(403, "Custom MCP connectors are disabled by feature flag policy.")
            cc = conn.execute(
                "select server_id, auth_type, enabled from connector_config where server_id = %s",
                (server_id,),
            ).fetchone()
            if not cc:
                raise HTTPException(404, f"unknown connector {server_id!r}")
            if cc["auth_type"] != "user_oauth":
                raise HTTPException(
                    400, f"connector {server_id!r} does not use per-user OAuth authentication"
                )
            if not cc["enabled"]:
                raise HTTPException(400, f"connector {server_id!r} is disabled")
            ct, nonce = encrypt_connector_user_secret(server_id, body.actor, cleaned)
            hint = _mask_secret_hint(cleaned)
            row = store_secret(
                conn,
                "connector_user",
                connector_id=server_id,
                principal_id=body.actor,
                ciphertext=ct,
                nonce=nonce,
                key_hint=hint,
                expires_at=body.expires_at,
                updated_by=body.actor,
            )
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('connector_user_secret', %s, 'upsert', %s)
                """,
                (
                    f"{server_id}:{body.actor}",
                    json.dumps({"server_id": server_id, "principal_id": body.actor, "key_hint": hint}),
                ),
            )
        return {
            "server_id": row["connector_id"],
            "connected": True,
            "key_hint": row["key_hint"],
            "expires_at": row["expires_at"],
            "updated_at": row["updated_at"],
        }

    @router.delete("/v1/connectors/{server_id}/user-secret")
    def delete_connector_user_secret(server_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        """Remove the signed-in user's own stored OAuth token for a connector."""
        with db.tx() as conn:
            require_active_principal(conn, actor)
            drop_secret(conn, "connector_user", connector_id=server_id, principal_id=actor)
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('connector_user_secret', %s, 'delete', %s)
                """,
                (
                    f"{server_id}:{actor}",
                    json.dumps({"server_id": server_id, "principal_id": actor}),
                ),
            )
        return {"server_id": server_id, "connected": False, "key_hint": ""}

    @router.get("/v1/internal/connector-user-secrets/{server_id}")
    def get_internal_connector_user_secret(
        server_id: str,
        task_id: str,
        principal_id: str,
        caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE,
    ) -> dict:
        """Strictly internal per-user OAuth token fetch for conclave-agents-worker ONLY.

        Enforces: running task owned by `principal_id`, active non-service human, enabled connector with
        `auth_type='user_oauth'` permitted in task's space, not expired, and shared-room read guard
        (`space.kind == 'personal'` unless `allow_shared_room_reads=True`).
        """
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(
                403, f"service {caller.name!r} is not authorized to read user connector secrets"
            )
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task or task["status"] != "running":
                return {"configured": False, "token": "", "blocked_reason": "task_not_running"}
            if task["requested_by"] != principal_id:
                raise HTTPException(403, "task principal mismatch for user connector secret")
            person = conn.execute(
                "select active, is_service from principal where principal_id = %s", (principal_id,)
            ).fetchone()
            if not person or not person.get("active", True) or person.get("is_service"):
                return {"configured": False, "token": "", "blocked_reason": "principal_ineligible"}
            space = conn.execute(
                "select space_id, kind, division_id, label_mode from space where space_id = %s",
                (task["space_id"],),
            ).fetchone()
            if not space:
                return {"configured": False, "token": "", "blocked_reason": "unknown_space"}
            pc = latest_platform_config(conn)
            if server_id in (pc.get("disabled_servers") or []):
                return {"configured": False, "token": "", "blocked_reason": "server_disabled"}
            if server_id not in _BUILTIN_MCP_SERVERS:
                from session_svc.features.evaluation import is_feature_enabled

                if not is_feature_enabled(
                    conn, "custom_connectors", task["requested_by"], space_id=space["space_id"]
                ):
                    return {"configured": False, "token": "", "blocked_reason": "feature_disabled"}
            cc = conn.execute("select * from connector_config where server_id = %s", (server_id,)).fetchone()
            if not cc or not cc.get("enabled") or cc.get("auth_type") != "user_oauth":
                return {"configured": False, "token": "", "blocked_reason": "connector_unavailable"}
            if not connector_permits_space(cc, space["space_id"], space.get("division_id")):
                return {"configured": False, "token": "", "blocked_reason": "space_not_permitted"}
            if cc.get("label_groups"):
                conn_lid = intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))
                ep = epoch_info(conn, space["space_id"], int(task["epoch"]))
                if not ep or not label_set_readable([conn_lid], set(ep["permitted_label_ids"])):
                    return {
                        "configured": False,
                        "token": "",
                        "blocked_reason": "connector_label_not_permitted",
                    }
            if space["kind"] != "personal" and not cc.get("allow_shared_room_reads"):
                return {"configured": False, "token": "", "blocked_reason": "personal_space_only"}
            if space["kind"] == "division":
                return {
                    "configured": False,
                    "token": "",
                    "blocked_reason": "shared_room_oauth_requires_private_room",
                }
            if not any(
                p == f"{server_id}.*" or p == "*" or p.startswith(f"{server_id}.")
                for p in (task.get("scope") or [])
            ):
                return {"configured": False, "token": "", "blocked_reason": "outside_task_scope"}
            now = datetime.now(UTC)
            if space["kind"] == "private":
                active_members = [
                    r["principal_id"]
                    for r in conn.execute(
                        """select m.principal_id from space_member m join principal p using (principal_id)
                           where m.space_id = %s and p.active and not p.is_service
                           order by m.principal_id""",
                        (space["space_id"],),
                    ).fetchall()
                ]
                if len(active_members) > 1:
                    if cc.get("access_mode") != "read_only" or not (cc.get("read_only_tools") or []):
                        return {
                            "configured": False,
                            "token": "",
                            "blocked_reason": "shared_room_oauth_requires_read_allowlist",
                        }
                    if effective_label_mode(conn, space) == Mode.STRICT:
                        return {
                            "configured": False,
                            "token": "",
                            "blocked_reason": "strict_mode_disallows_shared_oauth",
                        }
                member_rows: dict[str, dict] = {}
                for pid in active_members:
                    mrow = load_secret(conn, "connector_user", connector_id=server_id, principal_id=pid)
                    if not mrow:
                        reason = "not_connected" if pid == principal_id else "all_members_must_connect"
                        return {"configured": False, "token": "", "blocked_reason": reason}
                    if mrow.get("expires_at") is not None and mrow["expires_at"] <= now:
                        reason = "token_expired" if pid == principal_id else "all_members_must_connect"
                        return {"configured": False, "token": "", "blocked_reason": reason}
                    member_rows[pid] = mrow
                if principal_id not in member_rows:
                    return {"configured": False, "token": "", "blocked_reason": "not_connected"}
                tokens_by_member: dict[str, str] = {}
                try:
                    for pid, mrow in member_rows.items():
                        tokens_by_member[pid] = decrypt_connector_user_secret(
                            server_id, pid, mrow["ciphertext"], mrow["nonce"]
                        )
                except Exception as exc:
                    raise HTTPException(500, "stored user connector secret could not be decrypted") from exc
                if len(tokens_by_member) > 1:
                    return {
                        "configured": True,
                        "token": tokens_by_member[principal_id],
                        "tokens_by_member": tokens_by_member,
                    }
                return {"configured": True, "token": tokens_by_member[principal_id]}

            row = load_secret(conn, "connector_user", connector_id=server_id, principal_id=principal_id)
            if not row:
                return {"configured": False, "token": "", "blocked_reason": "not_connected"}
            if row.get("expires_at") is not None and row["expires_at"] <= now:
                return {"configured": False, "token": "", "blocked_reason": "token_expired"}
        try:
            token = decrypt_connector_user_secret(server_id, principal_id, row["ciphertext"], row["nonce"])
        except Exception as exc:
            raise HTTPException(500, "stored user connector secret could not be decrypted") from exc
        return {"configured": True, "token": token}
