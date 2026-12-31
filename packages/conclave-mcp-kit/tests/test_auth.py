"""The token verifier: only ES256 tokens from our broker, for this server's audience, unexpired, are accepted."""

import json
import time

import jwt
import pytest
from conclave_mcp_kit.auth import TaskTokenVerifier
from cryptography.hazmat.primitives.asymmetric import ec

AUD = "https://mcp.conclave.test/store1"
ISS = "https://broker.conclave.test"


@pytest.fixture(scope="module")
def keys():
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="k1", use="sig", alg="ES256")
    return key, {"keys": [jwk]}


def claims(**over):
    now = int(time.time())
    base = {
        "iss": ISS,
        "aud": AUD,
        "sub": "task:t1",
        "jti": "j1",
        "iat": now,
        "exp": now + 300,
        "space": "nw",
        "epoch": 1,
        "requested_by": "ana",
        "agent": "lead",
        "scope": "store1.search",
        "plabels_hash": "sha256:x",
        "root_task": "t1",
    }
    base.update(over)
    return base


def sign(key, payload, alg="ES256", kid="k1"):
    return jwt.encode(payload, key, algorithm=alg, headers={"kid": kid})


async def test_accepts_a_broker_token(keys):
    key, jwks = keys
    v = TaskTokenVerifier(audience=AUD, issuer=ISS, jwks=jwks)
    tok = await v.verify_token(sign(key, claims()))
    assert (
        tok is not None
        and tok.resource == AUD
        and tok.scopes == ["store1.search"]
        and tok.subject == "task:t1"
    )


@pytest.mark.parametrize(
    "change",
    [
        {"aud": "https://mcp.conclave.test/docs"},
        {"iss": "https://evil.example"},
        {"exp": int(time.time()) - 5},
    ],
)
async def test_refuses_wrong_audience_issuer_or_expired(keys, change):
    key, jwks = keys
    v = TaskTokenVerifier(audience=AUD, issuer=ISS, jwks=jwks)
    assert await v.verify_token(sign(key, claims(**change))) is None


async def test_refuses_other_keys_and_algorithms(keys):
    _, jwks = keys
    v = TaskTokenVerifier(audience=AUD, issuer=ISS, jwks=jwks)
    stranger = ec.generate_private_key(ec.SECP256R1())
    assert await v.verify_token(sign(stranger, claims())) is None
    assert (
        await v.verify_token(
            jwt.encode(
                claims(), "shared-secret-of-at-least-32-bytes!!", algorithm="HS256", headers={"kid": "k1"}
            )
        )
        is None
    )
    assert await v.verify_token("not-a-jwt") is None


async def test_refuses_tokens_missing_conclave_claims(keys):
    key, jwks = keys
    v = TaskTokenVerifier(audience=AUD, issuer=ISS, jwks=jwks)
    incomplete = claims()
    del incomplete["plabels_hash"]
    assert await v.verify_token(sign(key, incomplete)) is None
