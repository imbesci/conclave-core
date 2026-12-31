"""Token signers. Locally an ES256 key on disk; on AWS a KMS asymmetric key, so the private key never leaves KMS."""

from __future__ import annotations

import base64
import json
import os
from functools import cached_property
from pathlib import Path
from typing import Protocol

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _public_jwk(public_key: ec.EllipticCurvePublicKey, kid: str) -> dict:
    numbers = public_key.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64(numbers.x.to_bytes(32, "big")),
        "y": _b64(numbers.y.to_bytes(32, "big")),
        "kid": kid,
        "alg": "ES256",
        "use": "sig",
    }


class Signer(Protocol):
    kid: str

    def sign(self, claims: dict) -> str: ...

    def jwks(self) -> dict: ...


class LocalSigner:
    """ES256 key from CONCLAVE_BROKER_KEY_FILE, created on first run if missing (development only)."""

    def __init__(self, path: str | None = None) -> None:
        key_path = Path(path or os.environ.get("CONCLAVE_BROKER_KEY_FILE", ".conclave/broker-es256.pem"))
        if not key_path.exists():
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key = ec.generate_private_key(ec.SECP256R1())
            key_path.write_bytes(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            key_path.chmod(0o600)
        self._key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(
            self._key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        self.kid = _b64(digest.finalize())[:16]

    def sign(self, claims: dict) -> str:
        return jwt.encode(claims, self._key, algorithm="ES256", headers={"kid": self.kid})

    def jwks(self) -> dict:
        return {"keys": [_public_jwk(self._key.public_key(), self.kid)]}


class KmsSigner:
    """Signs with an AWS KMS ECC_NIST_P256 key (ECDSA_SHA_256)."""

    def __init__(self, key_id: str | None = None) -> None:
        import boto3

        self.key_id = key_id or os.environ["CONCLAVE_BROKER_KMS_KEY_ID"]
        self._kms = boto3.client("kms")
        self.kid = self.key_id.rsplit("/", 1)[-1][:16]

    @cached_property
    def _public_key(self) -> ec.EllipticCurvePublicKey:
        der = self._kms.get_public_key(KeyId=self.key_id)["PublicKey"]
        return serialization.load_der_public_key(der)

    def sign(self, claims: dict) -> str:
        header = {"alg": "ES256", "typ": "JWT", "kid": self.kid}
        signing_input = f"{_b64(json.dumps(header, separators=(',', ':')).encode())}.{_b64(json.dumps(claims, separators=(',', ':')).encode())}"
        der = self._kms.sign(
            KeyId=self.key_id,
            Message=signing_input.encode(),
            MessageType="RAW",
            SigningAlgorithm="ECDSA_SHA_256",
        )["Signature"]
        r, s = decode_dss_signature(der)
        return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

    def jwks(self) -> dict:
        return {"keys": [_public_jwk(self._public_key, self.kid)]}


def make_signer() -> Signer:
    if os.environ.get("CONCLAVE_BROKER_KMS_KEY_ID"):
        return KmsSigner()
    return LocalSigner()
