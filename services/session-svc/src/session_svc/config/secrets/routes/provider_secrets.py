from __future__ import annotations

import json
import os
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.config.secrets.encryption import (
    _AGENTS_WORKER_OR_CORE,
    _SUPPORTED_SECRET_PROVIDERS,
    _decrypt_provider_secret,
    _encrypt_provider_secret,
    _mask_secret_hint,
)
from session_svc.config.secrets.schemas import ProviderSecretIn
from session_svc.config.secrets.store import drop_secret, load_secret, store_secret


def _list_provider_secrets(actor: str, db: Database) -> dict:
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


def _put_provider_secret(provider: str, body: ProviderSecretIn, db: Database) -> dict:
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


def _delete_provider_secret(provider: str, actor: str, db: Database) -> dict:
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


def _get_internal_provider_secret(provider: str, caller: ServiceIdentity, db: Database) -> dict:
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


def add_provider_secrets_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/config/provider-secrets")
    def list_provider_secrets(actor: str, _=EdgeOrCoreCaller) -> dict:
        """Return masked status of configured LLM provider secrets (NEVER returns plaintext keys)."""
        return _list_provider_secrets(actor, db)

    @router.put("/v1/config/provider-secrets/{provider}")
    def put_provider_secret(provider: str, body: ProviderSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Store an AES-256-GCM encrypted provider API key (write-only; never written to WORM audit blobs)."""
        return _put_provider_secret(provider, body, db)

    @router.delete("/v1/config/provider-secrets/{provider}")
    def delete_provider_secret(provider: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        return _delete_provider_secret(provider, actor, db)

    @router.get("/v1/internal/provider-secrets/{provider}")
    def get_internal_provider_secret(provider: str, caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE) -> dict:
        """Strictly internal secret fetch for conclave-agents-worker ONLY (never exposed to edge/data/sandbox)."""
        return _get_internal_provider_secret(provider, caller, db)
