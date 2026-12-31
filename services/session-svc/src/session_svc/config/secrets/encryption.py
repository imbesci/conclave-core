from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from conclave_service import require_caller_roles
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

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
