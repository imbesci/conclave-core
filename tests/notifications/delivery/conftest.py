from __future__ import annotations

import base64
import json
import threading
from http.server import HTTPServer

import pytest

from tests.conftest import ok
from tests.notifications.delivery.helpers import World, _Sink


@pytest.fixture(scope="module")
def _agents(apps):
    tools = ["store1.search", "store1.get", "docs.search", "sandbox.*", "actions.email_send"]
    ok(apps["session"].post("/v1/agent-definitions", json={"role": "lead", "version": 1, "tools": tools}))


@pytest.fixture()
def w(apps, _agents) -> World:
    return World(apps)


@pytest.fixture()
def push(w, monkeypatch):
    """A push service of our own, and a browser subscribed to it."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    _Sink.seen, _Sink.answers = [], []
    server = HTTPServer(("127.0.0.1", 0), _Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    vapid = ec.generate_private_key(ec.SECP256R1())
    for k, v in {
        "CONCLAVE_VAPID_PRIVATE_KEY": b64(vapid.private_numbers().private_value.to_bytes(32, "big")),
        "CONCLAVE_VAPID_SUBJECT": "mailto:ops@firm.example",
        "CONCLAVE_PUSH_HOSTS": "127.0.0.1",
        "CONCLAVE_PUBLIC_URL": "https://conclave.firm.example",
    }.items():
        monkeypatch.setenv(k, v)
    browser, auth = ec.generate_private_key(ec.SECP256R1()), b"0123456789abcdef"
    point = browser.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    class Push:
        seen, answers = _Sink.seen, _Sink.answers

        def subscribe(self, who: str, path: str = "/one"):
            return w.s.post(
                "/v1/push-subscriptions",
                json={
                    "principal_id": who,
                    "endpoint": f"http://127.0.0.1:{server.server_port}{path}",
                    "p256dh": b64(point),
                    "auth": b64(auth),
                },
            )

        def go(self) -> list[dict]:
            """Everything due goes out; returns what the browser would show."""
            from session_svc.notifications.delivery.sending import wait_for_sends

            self.seen.clear()
            w.settle()
            waiting = w.sql("select count(*)::int as n from notification where fanned_out_at is null")[0]["n"]
            for _ in range(waiting // 200 + 1):
                w.job("notification-fanout")
            w.job("notification-send")
            wait_for_sends()
            return [self.open(body) for _, _, body in self.seen]

        def open(self, body: bytes) -> dict:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            salt, server_raw, record = body[:16], body[21:86], body[86:]
            theirs = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), server_raw)
            hkdf = lambda s, ikm, info, n: HKDF(
                algorithm=hashes.SHA256(), length=n, salt=s, info=info
            ).derive(ikm)
            ikm = hkdf(
                auth, browser.exchange(ec.ECDH(), theirs), b"WebPush: info\x00" + point + server_raw, 32
            )
            plain = AESGCM(hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)).decrypt(
                hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12), record, None
            )
            assert plain.endswith(b"\x02")
            return json.loads(plain[:-1])

    yield Push()
    server.shutdown()


@pytest.fixture()
def mailbox(monkeypatch):
    from session_svc.notifications import mailer

    sent: list = []

    class FakeSmtp:
        def __init__(self, host, port, timeout=0, **_):
            assert (host, port) == ("mail.firm.example", 25)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_message(self, msg):
            sent.append(msg)

    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSmtp)
    for k, v in {
        "CONCLAVE_SMTP_HOST": "mail.firm.example",
        "CONCLAVE_SMTP_PORT": "25",
        "CONCLAVE_SMTP_TLS": "none",
        "CONCLAVE_EMAIL_FROM": "Conclave <conclave@firm.example>",
        "CONCLAVE_EMAIL_DOMAIN": "firm.example",
        "CONCLAVE_PUBLIC_URL": "https://conclave.firm.example",
    }.items():
        monkeypatch.setenv(k, v)
    return sent
