"""AES-256-GCM encryption/decryption and API router for write-only external provider secrets."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from conclave_db import Database
from conclave_labels import Label, Mode, label_set_readable
from conclave_policy import effective_label_mode, intern_label
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, new_id, require_caller_roles
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import require_permission
from session_svc.access.viewer_access import require_active_principal
from session_svc.config.common import _BUILTIN_MCP_SERVERS, connector_permits_space, latest_platform_config
from session_svc.spaces.epochs import epoch_info

_EPHEMERAL_DEV_SECRET_KEY: bytes | None = None
_AGENTS_WORKER_OR_CORE = require_caller_roles("agents:conclave-agents-worker", "core:conclave-core")
_SUPPORTED_SECRET_PROVIDERS = frozenset({"openrouter"})


def _decode_aes256_key(raw_bytes: bytes, *, strict: bool) -> bytes:
    """Decode a 32-byte AES-256 key from raw bytes, base64, or hex.

    In k8s (strict=True) mode, rejects empty, corrupt, or <32-byte weak keys fail-closed (503) rather than
    hashing an empty/short string into a predictable key.
    """
    if len(raw_bytes) == 32:
        return raw_bytes
    stripped = raw_bytes.strip()
    if len(stripped) == 32:
        return stripped
    if not stripped:
        raise HTTPException(503, "configured secret encryption key is empty")
    try:
        text = stripped.decode("ascii")
    except UnicodeDecodeError as exc:
        if strict:
            raise HTTPException(
                503,
                "configured secret encryption key must be 32 raw bytes, base64-encoded 32 bytes, or 64 hex chars",
            ) from exc
        if len(stripped) >= 32:
            return hashlib.sha256(stripped).digest()
        raise HTTPException(503, "configured secret encryption key is too short") from exc
    try:
        decoded = base64.b64decode(text, validate=True)
        if len(decoded) == 32:
            return decoded
        if len(decoded) > 32:
            return hashlib.sha256(decoded).digest()
    except ValueError:
        pass
    if len(text) >= 64 and len(text) % 2 == 0:
        try:
            hx = bytes.fromhex(text)
            if len(hx) == 32:
                return hx
            if len(hx) > 32:
                return hashlib.sha256(hx).digest()
        except ValueError:
            pass
    if len(stripped) >= 32:
        return hashlib.sha256(stripped).digest()
    raise HTTPException(
        503, "configured secret encryption key must provide at least 32 bytes of key material"
    )


def _secret_encryption_key() -> bytes:
    """Resolve 32-byte AES-256-GCM key for `encrypted_secret` rows (fails closed in k8s mode if unset/weak)."""
    global _EPHEMERAL_DEV_SECRET_KEY
    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    env_key = os.environ.get("CONCLAVE_SECRET_ENC_KEY")
    if env_key is not None and env_key != "":
        return _decode_aes256_key(os.fsencode(env_key), strict=is_k8s)
    for file_env in ("CONCLAVE_SECRET_ENC_KEY_FILE", "CONCLAVE_TEMPORAL_CODEC_KEY_FILE"):
        p_str = os.environ.get(file_env, "").strip()
        if not p_str:
            continue
        p = Path(p_str)
        if p.is_file():
            return _decode_aes256_key(p.read_bytes(), strict=is_k8s)
    if is_k8s:
        raise HTTPException(
            503, "CONCLAVE_SECRET_ENC_KEY or CONCLAVE_SECRET_ENC_KEY_FILE must be configured in k8s mode"
        )
    if _EPHEMERAL_DEV_SECRET_KEY is None:
        _EPHEMERAL_DEV_SECRET_KEY = os.urandom(32)
    return _EPHEMERAL_DEV_SECRET_KEY


def _encrypt_provider_secret(provider: str, secret: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = AESGCM(_secret_encryption_key()).encrypt(nonce, secret.encode("utf-8"), provider.encode("utf-8"))
    return ct, nonce


def _decrypt_provider_secret(provider: str, ciphertext: bytes, nonce: bytes) -> str:
    return (
        AESGCM(_secret_encryption_key())
        .decrypt(bytes(nonce), bytes(ciphertext), provider.encode("utf-8"))
        .decode("utf-8")
    )


def _mask_secret_hint(secret: str) -> str:
    s = secret.strip()
    if len(s) >= 20:
        return f"…{s[-4:]}"
    return "configured"


class ProviderSecretIn(BaseModel):
    actor: str
    api_key: str = Field(min_length=8, max_length=512)
    reason: str = Field(default="Updated provider API key", min_length=3, max_length=500)


class ProviderSecretDeleteIn(BaseModel):
    actor: str
    reason: str = Field(default="Cleared provider API key", min_length=3, max_length=500)


class ConnectorSecretIn(BaseModel):
    actor: str
    token: str = Field(min_length=4, max_length=2048)
    reason: str = Field(default="Updated connector bearer secret", min_length=3, max_length=500)


class ConnectorUserSecretIn(BaseModel):
    actor: str
    token: str = Field(min_length=4, max_length=4096)
    expires_at: datetime | None = None


def encrypt_connector_secret(server_id: str, secret: str) -> tuple[bytes, bytes]:
    return _encrypt_provider_secret(f"connector:{server_id}", secret)


def decrypt_connector_secret(server_id: str, ciphertext: bytes, nonce: bytes) -> str:
    return _decrypt_provider_secret(f"connector:{server_id}", ciphertext, nonce)


def encrypt_connector_user_secret(server_id: str, principal_id: str, secret: str) -> tuple[bytes, bytes]:
    return _encrypt_provider_secret(f"connector_user:{server_id}:{principal_id}", secret)


def decrypt_connector_user_secret(server_id: str, principal_id: str, ciphertext: bytes, nonce: bytes) -> str:
    return _decrypt_provider_secret(f"connector_user:{server_id}:{principal_id}", ciphertext, nonce)


def encrypt_event_source_secret(source_id: str, secret: str) -> tuple[bytes, bytes]:
    return _encrypt_provider_secret(f"event_source:{source_id}", secret)


def decrypt_event_source_secret(source_id: str, ciphertext: bytes, nonce: bytes) -> str:
    return _decrypt_provider_secret(f"event_source:{source_id}", ciphertext, nonce)


_SECRET_SCOPES: dict[str, tuple[str, ...]] = {
    "provider": ("provider",),
    "connector": ("connector_id",),
    "connector_user": ("connector_id", "principal_id"),
    "event_source": ("event_source_id",),
    "file_source": ("file_source_id",),
    "file_source_user": ("file_source_id", "principal_id"),
}


def _secret_scope(scope_kind: str, owner: dict[str, str]) -> tuple[tuple[str, ...], list[str]]:
    cols = _SECRET_SCOPES[scope_kind]
    if set(owner) != set(cols):
        raise ValueError(f"a {scope_kind} secret is named by {', '.join(cols)}")
    return cols, [owner[c] for c in cols]


def _secret_where(scope_kind: str, owner: dict[str, str]) -> tuple[str, list[str]]:
    cols, values = _secret_scope(scope_kind, owner)
    return " and ".join(["scope_kind = %s", *(f"{c} = %s" for c in cols)]), [scope_kind, *values]


def load_secret(conn, scope_kind: str, **owner: str) -> dict | None:
    """The one stored secret of this owner, still sealed."""
    where, args = _secret_where(scope_kind, owner)
    return conn.execute(f"select * from encrypted_secret where {where}", args).fetchone()


def store_secret(
    conn,
    scope_kind: str,
    *,
    ciphertext: bytes,
    nonce: bytes,
    key_hint: str = "",
    account: str | None = None,
    expires_at: datetime | None = None,
    updated_by: str = "",
    **owner: str,
) -> dict:
    """Keep this owner's secret, in place of the one it had. ``account=None`` or ``""`` keeps the account there was.

    The returned row says ``fresh`` when the owner had none before.
    """
    cols, values = _secret_scope(scope_kind, owner)
    return conn.execute(
        f"""
        insert into encrypted_secret
          (secret_id, scope_kind, {", ".join(cols)}, ciphertext, nonce, key_hint, account, expires_at, updated_by)
        values (%s, %s, {", ".join("%s" for _ in cols)}, %s, %s, %s, %s, %s, %s)
        on conflict ({", ".join(cols)}) where scope_kind = '{scope_kind}' do update
          set ciphertext = excluded.ciphertext, nonce = excluded.nonce, key_hint = excluded.key_hint,
              account = case when excluded.account = '' then encrypted_secret.account else excluded.account end,
              expires_at = excluded.expires_at, updated_by = excluded.updated_by, updated_at = now()
        returning *, (xmax = 0) as fresh
        """,
        (
            new_id("sec"),
            scope_kind,
            *values,
            ciphertext,
            nonce,
            key_hint,
            account or "",
            expires_at,
            updated_by,
        ),
    ).fetchone()


def drop_secret(conn, scope_kind: str, **owner: str) -> list[dict]:
    """Delete the stored secret of this owner. Naming only some of the columns deletes for every owner that matches:
    ``drop_secret(conn, "connector_user", connector_id=...)`` signs everybody out of that connector."""
    cols = _SECRET_SCOPES[scope_kind]
    if not owner or set(owner) - set(cols):
        raise ValueError(f"a {scope_kind} secret is named by {', '.join(cols)}")
    where = " and ".join(["scope_kind = %s", *(f"{c} = %s" for c in owner)])
    return conn.execute(
        f"delete from encrypted_secret where {where} returning principal_id", [scope_kind, *owner.values()]
    ).fetchall()


def build_secrets_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/config/provider-secrets")
    def list_provider_secrets(actor: str, _=EdgeOrCoreCaller) -> dict:
        """Return masked status of configured LLM provider secrets (NEVER returns plaintext keys)."""
        with db.tx() as conn:
            require_permission(conn, actor, "keys.manage")
            rows = {
                r["provider"]: r
                for r in conn.execute(
                    "select provider, key_hint, updated_by, updated_at from encrypted_secret where scope_kind = 'provider'"
                ).fetchall()
            }
        out: dict[str, Any] = {}
        for prov in sorted(_SUPPORTED_SECRET_PROVIDERS):
            row = rows.get(prov)
            env_key = os.environ.get("OPENROUTER_API_KEY", "").strip() if prov == "openrouter" else ""
            if row:
                out[prov] = {
                    "configured": True,
                    "source": "stored",
                    "hint": row["key_hint"],
                    "updated_by": row["updated_by"],
                    "updated_at": row["updated_at"],
                }
            elif env_key:
                out[prov] = {
                    "configured": True,
                    "source": "env",
                    "hint": _mask_secret_hint(env_key),
                    "updated_by": "environment",
                    "updated_at": None,
                }
            else:
                out[prov] = {
                    "configured": False,
                    "source": "none",
                    "hint": "",
                    "updated_by": None,
                    "updated_at": None,
                }
        return out

    @router.put("/v1/config/provider-secrets/{provider}")
    def put_provider_secret(provider: str, body: ProviderSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Store an AES-256-GCM encrypted provider API key (write-only; never written to WORM audit blobs)."""
        if provider not in _SUPPORTED_SECRET_PROVIDERS:
            raise HTTPException(400, f"unsupported provider {provider!r}")
        cleaned = body.api_key.strip()
        if len(cleaned) < 8 or any(c.isspace() or ord(c) < 32 for c in cleaned):
            raise HTTPException(400, "API key must be at least 8 printable non-whitespace characters")
        ct, nonce = _encrypt_provider_secret(provider, cleaned)
        hint = _mask_secret_hint(cleaned)
        with db.tx() as conn:
            require_permission(conn, body.actor, "keys.manage")
            row = store_secret(
                conn,
                "provider",
                provider=provider,
                ciphertext=ct,
                nonce=nonce,
                key_hint=hint,
                updated_by=body.actor,
            )
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('provider_secret', %s, 'upsert', %s)
                """,
                (
                    provider,
                    json.dumps(
                        {"provider": provider, "key_hint": hint, "actor": body.actor, "reason": body.reason}
                    ),
                ),
            )
        return {
            "provider": row["provider"],
            "configured": True,
            "source": "stored",
            "hint": row["key_hint"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }

    @router.delete("/v1/config/provider-secrets/{provider}")
    def delete_provider_secret(provider: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        if provider not in _SUPPORTED_SECRET_PROVIDERS:
            raise HTTPException(400, f"unsupported provider {provider!r}")
        with db.tx() as conn:
            require_permission(conn, actor, "keys.manage")
            drop_secret(conn, "provider", provider=provider)
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('provider_secret', %s, 'delete', %s)
                """,
                (provider, json.dumps({"provider": provider, "actor": actor})),
            )
        return {"provider": provider, "configured": False, "source": "none", "hint": ""}

    @router.get("/v1/internal/provider-secrets/{provider}")
    def get_internal_provider_secret(provider: str, caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE) -> dict:
        """Strictly internal secret fetch for conclave-agents-worker ONLY (never exposed to edge/data/sandbox)."""
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(403, f"service {caller.name!r} is not authorized to read provider secrets")
        if provider not in _SUPPORTED_SECRET_PROVIDERS:
            raise HTTPException(400, f"unsupported provider {provider!r}")
        with db.tx() as conn:
            row = load_secret(conn, "provider", provider=provider)
        if not row:
            return {"configured": False, "api_key": ""}
        try:
            key = _decrypt_provider_secret(provider, row["ciphertext"], row["nonce"])
        except Exception as exc:
            raise HTTPException(500, "stored provider secret could not be decrypted") from exc
        return {"configured": True, "api_key": key}

    @router.put("/v1/connectors/{server_id}/secret")
    def put_connector_secret(server_id: str, body: ConnectorSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Store an AES-256-GCM encrypted bearer token for an external MCP connector (write-only)."""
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
                from session_svc.features.features import is_feature_enabled

                if not is_feature_enabled(conn, "custom_connectors", body.actor):
                    raise HTTPException(403, "Custom MCP connectors are disabled by feature flag policy.")
            if not conn.execute(
                "select 1 from connector_config where server_id = %s", (server_id,)
            ).fetchone():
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

    @router.delete("/v1/connectors/{server_id}/secret")
    def delete_connector_secret(server_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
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

    @router.get("/v1/internal/connector-secrets/{server_id}")
    def get_internal_connector_secret(
        server_id: str, task_id: str, caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE
    ) -> dict:
        """Strictly internal secret fetch for conclave-agents-worker ONLY (task_id required, P2-M11, P2-C4)."""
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
                from session_svc.features.features import is_feature_enabled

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
                from session_svc.features.features import is_feature_enabled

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
                from session_svc.features.features import is_feature_enabled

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

    return router
