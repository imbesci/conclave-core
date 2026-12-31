"""Web push: VAPID (RFC 8292) and message encryption (RFC 8291, aes128gcm), with nothing but ``cryptography``.

Off unless ``CONCLAVE_VAPID_PRIVATE_KEY`` is set (the base64url private key ``npx web-push generate-vapid-keys`` prints)
with ``CONCLAVE_VAPID_SUBJECT`` (a ``mailto:`` or ``https:`` contact for the push services). The browser hands us the
address to post to, so only known push services are accepted; ``CONCLAVE_PUSH_HOSTS`` adds hosts, comma separated.
"""

from __future__ import annotations

import base64
import json
import os
import time
from urllib.parse import urlparse

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_HOSTS = {"fcm.googleapis.com", "updates.push.services.mozilla.com", "web.push.apple.com"}
_SUFFIXES = (".push.apple.com", ".notify.windows.com", ".push.services.mozilla.com")
MAX_PLAINTEXT = 3000


class PushGone(Exception):
    """The browser dropped this subscription; delete it."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _private_key() -> ec.EllipticCurvePrivateKey | None:
    raw = os.environ.get("CONCLAVE_VAPID_PRIVATE_KEY", "").strip()
    if not raw or not os.environ.get("CONCLAVE_VAPID_SUBJECT", "").startswith(("mailto:", "https:")):
        return None
    try:
        return ec.derive_private_key(int.from_bytes(_unb64(raw), "big"), ec.SECP256R1())
    except ValueError:
        return None


def _point(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def public_key() -> str | None:
    """What the browser needs to subscribe, or ``None`` when push isn't set up."""
    key = _private_key()
    return _b64(_point(key.public_key())) if key else None


def _extra_hosts() -> set[str]:
    return {h.strip().lower() for h in os.environ.get("CONCLAVE_PUSH_HOSTS", "").split(",") if h.strip()}


def endpoint_ok(url: str) -> bool:
    """True for a known push service over https. A host added by configuration may be plain http on this machine only."""
    try:
        u = urlparse(url)
        host, port = (u.hostname or "").lower(), u.port
    except ValueError:
        return False
    if u.username or u.password or not host:
        return False
    if host in _extra_hosts():
        return u.scheme == "https" or (u.scheme == "http" and host in ("127.0.0.1", "localhost"))
    return u.scheme == "https" and port in (None, 443) and (host in _HOSTS or host.endswith(_SUFFIXES))


def keys_ok(p256dh: str, auth: str) -> bool:
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _unb64(p256dh))
        return len(_unb64(auth)) == 16
    except ValueError:
        return False


def encrypt(plaintext: bytes, p256dh: str, auth: str, *, salt: bytes | None = None, key=None) -> bytes:
    theirs_raw, secret = _unb64(p256dh), _unb64(auth)
    theirs = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), theirs_raw)
    mine = key or ec.generate_private_key(ec.SECP256R1())
    mine_raw = _point(mine.public_key())
    salt = salt or os.urandom(16)

    def hkdf(salt_: bytes, ikm: bytes, info: bytes, n: int) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt_, info=info).derive(ikm)

    ikm = hkdf(secret, mine.exchange(ec.ECDH(), theirs), b"WebPush: info\x00" + theirs_raw + mine_raw, 32)
    cek = hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    record = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    return salt + (4096).to_bytes(4, "big") + bytes([len(mine_raw)]) + mine_raw + record


def _authorization(endpoint: str, key: ec.EllipticCurvePrivateKey) -> str:
    u = urlparse(endpoint)
    head = _b64(json.dumps({"typ": "JWT", "alg": "ES256"}).encode())
    claims = {
        "aud": f"{u.scheme}://{u.netloc}",
        "exp": int(time.time()) + 12 * 3600,
        "sub": os.environ["CONCLAVE_VAPID_SUBJECT"],
    }
    signed = f"{head}.{_b64(json.dumps(claims).encode())}"
    r, s = decode_dss_signature(key.sign(signed.encode(), ec.ECDSA(hashes.SHA256())))
    return f"vapid t={signed}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}, k={_b64(_point(key.public_key()))}"


def send(
    endpoint: str, p256dh: str, auth: str, payload: dict, *, topic: str, urgent: bool, ttl: int = 86_400
) -> None:
    """Send one push. ``topic`` makes a repeat replace the first one instead of showing twice."""
    key = _private_key()
    if key is None or not endpoint_ok(endpoint):
        raise RuntimeError("push is not set up for this address")
    body = json.dumps(payload, separators=(",", ":")).encode()
    if len(body) > MAX_PLAINTEXT:
        body = json.dumps({**payload, "body": ""}, separators=(",", ":")).encode()
    r = httpx.post(
        endpoint,
        content=encrypt(body, p256dh, auth),
        headers={
            "Authorization": _authorization(endpoint, key),
            "Content-Encoding": "aes128gcm",
            "Content-Type": "application/octet-stream",
            "TTL": str(ttl),
            "Topic": topic[-32:],
            "Urgency": "high" if urgent else "normal",
        },
        timeout=10,
        follow_redirects=False,
    )
    if r.status_code in (404, 410):
        raise PushGone
    if r.status_code >= 300:
        raise RuntimeError(f"push service answered {r.status_code}")
