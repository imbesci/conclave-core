from __future__ import annotations

import asyncio
import logging

import jwt
from conclave_contracts import TaskTokenClaims
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

log = logging.getLogger("conclave.mcp.auth")


class TaskTokenVerifier:
    """Verifies broker-minted ES256 task tokens for exactly one audience (this server).

    Keys come from the broker's JWKS endpoint, or a static JWKS in tests.
    """

    def __init__(self, *, audience: str, issuer: str, jwks_url: str | None = None, jwks: dict | None = None) -> None:
        self.audience = audience
        self.issuer = issuer
        self._client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300) if jwks_url else None
        self._static = {k["kid"]: jwt.PyJWK(k) for k in (jwks or {}).get("keys", [])}

    def _key(self, token: str):
        kid = jwt.get_unverified_header(token).get("kid")
        if kid in self._static:
            return self._static[kid].key
        if not self._client:
            raise jwt.InvalidKeyError(f"unknown key id {kid}")
        return self._client.get_signing_key(kid).key

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            key = await asyncio.to_thread(self._key, token)
            claims = jwt.decode(
                token,
                key,
                algorithms=["ES256"],
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "aud", "iss", "sub", "jti"]},
            )
            parsed = TaskTokenClaims(**claims)
        except Exception as exc:  # noqa: BLE001 - any failure is a refusal; never echo token contents
            log.info("token refused: %s", type(exc).__name__)
            return None
        return AccessToken(
            token=token,
            client_id=f"agent:{parsed.agent}",
            scopes=parsed.scope.split(),
            expires_at=parsed.exp,
            resource=parsed.aud,
            subject=parsed.sub,
            claims=claims,
        )


def current_claims() -> TaskTokenClaims:
    token = get_access_token()
    if token is None or not token.claims:
        raise PermissionError("no task token on this request")
    return TaskTokenClaims(**token.claims)
