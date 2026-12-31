from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_service import EdgeOrCoreCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.connector_urls import connector_permits_space
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.secrets.encryption import _AGENTS_WORKER_OR_CORE, _mask_secret_hint
from session_svc.config.secrets.encryption_by_kind import decrypt_connector_secret, encrypt_connector_secret
from session_svc.config.secrets.schemas import ConnectorSecretIn
from session_svc.config.secrets.store import drop_secret, load_secret, store_secret
from session_svc.spaces.epochs import epoch_info


def _put_connector_secret(server_id: str, body: ConnectorSecretIn, db: Database) -> dict:
    cleaned = body.token.strip()
    if len(cleaned) < 4 or any(ord(c) < 32 or c in "\r\n" for c in cleaned):
        raise HTTPException(
            400, "connector token must be at least 4 printable characters without line breaks"
        )
    ct, nonce = encrypt_connector_secret(server_id, cleaned)
    hint = _mask_secret_hint(cleaned)
    with db.tx() as conn:
        require_permission(conn, body.actor, "connectors.manage")
        if server_id not in _BUILTIN_MCP_SERVERS:
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "custom_connectors", body.actor):
                raise HTTPException(403, "Custom MCP connectors are disabled by feature flag policy.")
        if not conn.execute("select 1 from connector_config where server_id = %s", (server_id,)).fetchone():
            raise HTTPException(404, f"unknown connector {server_id!r}")
        row = store_secret(
            conn,
            "connector",
            connector_id=server_id,
            ciphertext=ct,
            nonce=nonce,
            key_hint=hint,
            updated_by=body.actor,
        )
        conn.execute(
            "update connector_config set catalog_version = catalog_version + 1, updated_at = now() where server_id = %s",
            (server_id,),
        )
        conn.execute(
            """
                insert into audit_event (stream, record_id, op, record)
                values ('connector_secret', %s, 'upsert', %s)
                """,
            (
                server_id,
                json.dumps(
                    {"server_id": server_id, "key_hint": hint, "actor": body.actor, "reason": body.reason}
                ),
            ),
        )
    return {
        "server_id": row["connector_id"],
        "has_secret": True,
        "secret_hint": row["key_hint"],
        "updated_by": row["updated_by"],
        "updated_at": row["updated_at"],
    }


def _delete_connector_secret(server_id: str, actor: str, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, actor, "connectors.manage")
        drop_secret(conn, "connector", connector_id=server_id)
        conn.execute(
            "update connector_config set catalog_version = catalog_version + 1, updated_at = now() where server_id = %s",
            (server_id,),
        )
        conn.execute(
            """
                insert into audit_event (stream, record_id, op, record)
                values ('connector_secret', %s, 'delete', %s)
                """,
            (server_id, json.dumps({"server_id": server_id, "actor": actor})),
        )
    return {"server_id": server_id, "has_secret": False, "secret_hint": ""}


def _get_internal_connector_secret(
    server_id: str, task_id: str, caller: ServiceIdentity, db: Database
) -> dict:
    if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
        raise HTTPException(403, f"service {caller.name!r} is not authorized to read connector secrets")
    with db.tx() as conn:
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
        if not task or task["status"] != "running":
            return {"configured": False, "token": "", "blocked_reason": "task_not_running"}
        space = conn.execute(
            "select space_id, kind, division_id from space where space_id = %s", (task["space_id"],)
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
        if not cc or not cc.get("enabled"):
            return {"configured": False, "token": "", "blocked_reason": "connector_unavailable"}
        if not connector_permits_space(cc, space["space_id"], space.get("division_id")):
            return {"configured": False, "token": "", "blocked_reason": "space_not_permitted"}
        if (
            cc.get("auth_type") != "user_oauth"
            and not cc.get("label_groups")
            and not cc.get("is_public_data")
        ):
            return {"configured": False, "token": "", "blocked_reason": "connector_unclassified"}
        if cc.get("label_groups"):
            conn_lid = intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))
            ep = epoch_info(conn, task["space_id"], int(task["epoch"]))
            if not ep or not label_set_readable([conn_lid], set(ep["permitted_label_ids"])):
                return {
                    "configured": False,
                    "token": "",
                    "blocked_reason": "connector_label_not_permitted",
                }
        if not any(
            p == f"{server_id}.*" or p == "*" or p.startswith(f"{server_id}.")
            for p in (task.get("scope") or [])
        ):
            return {"configured": False, "token": "", "blocked_reason": "outside_task_scope"}
        row = load_secret(conn, "connector", connector_id=server_id)
    if not row:
        return {"configured": False, "token": ""}
    try:
        token = decrypt_connector_secret(server_id, row["ciphertext"], row["nonce"])
    except Exception as exc:
        raise HTTPException(500, "stored connector secret could not be decrypted") from exc
    return {"configured": True, "token": token}


def add_connector_secrets_routes(router: APIRouter, db: Database) -> None:
    @router.put("/v1/connectors/{server_id}/secret")
    def put_connector_secret(server_id: str, body: ConnectorSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Store an AES-256-GCM encrypted bearer token for an external MCP connector (write-only)."""
        return _put_connector_secret(server_id, body, db)

    @router.delete("/v1/connectors/{server_id}/secret")
    def delete_connector_secret(server_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        return _delete_connector_secret(server_id, actor, db)

    @router.get("/v1/internal/connector-secrets/{server_id}")
    def get_internal_connector_secret(
        server_id: str, task_id: str, caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE
    ) -> dict:
        """Strictly internal secret fetch for conclave-agents-worker ONLY (task_id required, P2-M11, P2-C4)."""
        return _get_internal_connector_secret(server_id, task_id, caller, db)
