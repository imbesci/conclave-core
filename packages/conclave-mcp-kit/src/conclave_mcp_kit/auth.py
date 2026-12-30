from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import Any

import jwt
from conclave_contracts import TaskTokenClaims
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

log = logging.getLogger("conclave.mcp.auth")


class _ParsedAccessToken(AccessToken):
    """AccessToken carrying pre-validated TaskTokenClaims to avoid duplicate Pydantic validation per call."""

    parsed_claims: TaskTokenClaims | None = None


class TaskTokenVerifier:
    """Verifies broker-minted ES256 task tokens for exactly one audience (this server).

    Keys come from the broker's JWKS endpoint, or a static JWKS in tests. Cached keys are resolved
    synchronously on the event loop without spawning a worker-thread hop per request.
    """

    def __init__(self, *, audience: str, issuer: str, jwks_url: str | None = None, jwks: dict | None = None) -> None:
        self.audience = audience
        self.issuer = issuer
        self._lifespan = 300.0
        self._client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=int(self._lifespan)) if jwks_url else None
        self._static = {k["kid"]: jwt.PyJWK(k) for k in (jwks or {}).get("keys", [])}
        self._key_lock = threading.Lock()
        self._cached_keys: dict[str, tuple[Any, float]] = {}
        self._unknown_kids: dict[str, float] = {}
        self._unknown_ttl = 5.0

    def _key_cached(self, kid: str | None) -> Any | None:
        if kid in self._static:
            return self._static[kid].key
        if not kid:
            return None
        hit = self._cached_keys.get(kid)
        if hit is not None and time.monotonic() < hit[1]:
            return hit[0]
        return None

    def _fetch_key(self, kid: str | None) -> Any:
        if kid in self._static:
            return self._static[kid].key
        if not self._client or not kid:
            raise jwt.InvalidKeyError(f"unknown key id {kid}")
        now = time.monotonic()
        with self._key_lock:
            hit = self._cached_keys.get(kid)
            if hit is not None and now < hit[1]:
                return hit[0]
            neg_exp = self._unknown_kids.get(kid)
            if neg_exp is not None and now < neg_exp:
                raise jwt.InvalidKeyError(f"unknown key id {kid}")
        # Fetch outside _key_lock so unknown-kid floods cannot stall legitimate JWKS refreshes.
        try:
            key = self._client.get_signing_key(kid).key
        except jwt.PyJWKClientConnectionError:
            raise
        except jwt.PyJWKClientError:
            with self._key_lock:
                if len(self._unknown_kids) >= 256:
                    self._unknown_kids = {k: v for k, v in self._unknown_kids.items() if v > now}
                if len(self._unknown_kids) < 256:
                    self._unknown_kids[kid] = time.monotonic() + self._unknown_ttl
            raise
        with self._key_lock:
            self._unknown_kids.pop(kid, None)
            self._cached_keys[kid] = (key, time.monotonic() + self._lifespan)
            return key

    def _key(self, token: str):
        kid = jwt.get_unverified_header(token).get("kid")
        return self._key_cached(kid) or self._fetch_key(kid)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            kid = jwt.get_unverified_header(token).get("kid")
            key = self._key_cached(kid)
            if key is None:
                key = await asyncio.to_thread(self._fetch_key, kid)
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
        return _ParsedAccessToken(
            token=token,
            client_id=f"agent:{parsed.agent}",
            scopes=parsed.scope.split(),
            expires_at=parsed.exp,
            resource=parsed.aud,
            subject=parsed.sub,
            claims=claims,
            parsed_claims=parsed,
        )


def current_claims() -> TaskTokenClaims:
    token = get_access_token()
    if token is None or not token.claims:
        raise PermissionError("no task token on this request")
    parsed = getattr(token, "parsed_claims", None)
    if isinstance(parsed, TaskTokenClaims):
        return parsed
    return TaskTokenClaims(**token.claims)
