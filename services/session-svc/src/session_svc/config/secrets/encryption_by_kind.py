from __future__ import annotations

from session_svc.config.secrets.encryption import _decrypt_provider_secret, _encrypt_provider_secret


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
