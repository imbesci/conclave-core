"""AES-256-GCM encryption/decryption and API router for write-only external provider secrets."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, require_caller_roles
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import _require_platform_admin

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
                503, "configured secret encryption key must be 32 raw bytes, base64-encoded 32 bytes, or 64 hex chars"
            ) from exc
        if len(stripped) >= 32:
            return hashlib.sha256(stripped).digest()
        raise HTTPException(503, "configured secret encryption key is too short") from exc
    # Try base64 first (e.g. `openssl rand -base64 32` -> 32 bytes)
    try:
        decoded = base64.b64decode(text, validate=True)
        if len(decoded) == 32:
            return decoded
        if len(decoded) > 32:
            return hashlib.sha256(decoded).digest()
    except ValueError:
        pass
    # Try hex (e.g. `openssl rand -hex 32` -> 64 hex chars -> 32 bytes)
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
    """Resolve 32-byte AES-256-GCM key for encrypted provider_secret rows (fails closed in k8s mode if unset/weak)."""
    global _EPHEMERAL_DEV_SECRET_KEY
    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    env_key = os.environ.get("CONCLAVE_SECRET_ENC_KEY")
    if env_key is not None and env_key != "":
        # Use os.fsencode so non-UTF-8 raw-byte secrets round-trip via surrogateescape without UnicodeEncodeError (LOW-4).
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
    return AESGCM(_secret_encryption_key()).decrypt(
        bytes(nonce), bytes(ciphertext), provider.encode("utf-8")
    ).decode("utf-8")


def _mask_secret_hint(secret: str) -> str:
    s = secret.strip()
    if len(s) >= 14:
        return f"{s[:6]}…{s[-4:]}"
    if len(s) >= 6:
        return f"…{s[-4:]}"
    return "••••"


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


def encrypt_connector_secret(server_id: str, secret: str) -> tuple[bytes, bytes]:
    return _encrypt_provider_secret(f"connector:{server_id}", secret)


def decrypt_connector_secret(server_id: str, ciphertext: bytes, nonce: bytes) -> str:
    return _decrypt_provider_secret(f"connector:{server_id}", ciphertext, nonce)


def build_secrets_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/config/provider-secrets")
    def list_provider_secrets(actor: str, _=EdgeOrCoreCaller) -> dict:
        """Return masked status of configured LLM provider secrets (NEVER returns plaintext keys)."""
        with db.tx() as conn:
            _require_platform_admin(conn, actor)
            rows = {r["provider"]: r for r in conn.execute("select provider, key_hint, updated_by, updated_at from provider_secret").fetchall()}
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
                out[prov] = {"configured": False, "source": "none", "hint": "", "updated_by": None, "updated_at": None}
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
            _require_platform_admin(conn, body.actor)
            row = conn.execute(
                """
                insert into provider_secret (provider, ciphertext, nonce, key_hint, updated_by, updated_at)
                values (%s, %s, %s, %s, %s, now())
                on conflict (provider) do update
                  set ciphertext = excluded.ciphertext, nonce = excluded.nonce,
                      key_hint = excluded.key_hint, updated_by = excluded.updated_by, updated_at = now()
                returning provider, key_hint, updated_by, updated_at
                """,
                (provider, ct, nonce, hint, body.actor),
            ).fetchone()
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('provider_secret', %s, 'upsert', %s)
                """,
                (
                    provider,
                    json.dumps({"provider": provider, "key_hint": hint, "actor": body.actor, "reason": body.reason}),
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
            _require_platform_admin(conn, actor)
            conn.execute("delete from provider_secret where provider = %s", (provider,))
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
            row = conn.execute(
                "select ciphertext, nonce from provider_secret where provider = %s", (provider,)
            ).fetchone()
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
            raise HTTPException(400, "connector token must be at least 4 printable characters without line breaks")
        ct, nonce = encrypt_connector_secret(server_id, cleaned)
        hint = _mask_secret_hint(cleaned)
        with db.tx() as conn:
            _require_platform_admin(conn, body.actor)
            if not conn.execute("select 1 from connector_config where server_id = %s", (server_id,)).fetchone():
                raise HTTPException(404, f"unknown connector {server_id!r}")
            row = conn.execute(
                """
                insert into connector_secret (server_id, ciphertext, nonce, key_hint, updated_by, updated_at)
                values (%s, %s, %s, %s, %s, now())
                on conflict (server_id) do update
                  set ciphertext = excluded.ciphertext, nonce = excluded.nonce,
                      key_hint = excluded.key_hint, updated_by = excluded.updated_by, updated_at = now()
                returning server_id, key_hint, updated_by, updated_at
                """,
                (server_id, ct, nonce, hint, body.actor),
            ).fetchone()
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
                    json.dumps({"server_id": server_id, "key_hint": hint, "actor": body.actor, "reason": body.reason}),
                ),
            )
        return {
            "server_id": row["server_id"],
            "has_secret": True,
            "secret_hint": row["key_hint"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }

    @router.delete("/v1/connectors/{server_id}/secret")
    def delete_connector_secret(server_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_platform_admin(conn, actor)
            conn.execute("delete from connector_secret where server_id = %s", (server_id,))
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
    def get_internal_connector_secret(server_id: str, caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE) -> dict:
        """Strictly internal secret fetch for conclave-agents-worker ONLY (never exposed to edge/data/sandbox)."""
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(403, f"service {caller.name!r} is not authorized to read connector secrets")
        with db.tx() as conn:
            row = conn.execute(
                "select ciphertext, nonce from connector_secret where server_id = %s", (server_id,)
            ).fetchone()
        if not row:
            return {"configured": False, "token": ""}
        try:
            token = decrypt_connector_secret(server_id, row["ciphertext"], row["nonce"])
        except Exception as exc:
            raise HTTPException(500, "stored connector secret could not be decrypted") from exc
        return {"configured": True, "token": token}

    return router
