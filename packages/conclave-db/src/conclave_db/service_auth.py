"""Service-to-service authentication for internal APIs.

Two modes, chosen by ``CONCLAVE_SERVICE_AUTH``:

* ``static`` (local development): callers send ``Authorization: Bearer $CONCLAVE_SERVICE_TOKEN`` and name
  themselves in ``X-Conclave-Service``.
* ``k8s`` (EKS): callers send their projected service-account token (audience ``conclave-internal``). We verify it
  with the Kubernetes TokenReview API and take the identity from the service account, so no shared secret
  exists anywhere. Only service accounts listed in ``CONCLAVE_ALLOWED_CALLERS`` (namespace:name,...) pass.
"""

from __future__ import annotations

import atexit
import base64
import contextlib
import hashlib
import hmac
import json
import os
import threading
import time
import weakref
from dataclasses import dataclass
from pathlib import Path

import httpx
from conclave_telemetry import inject_trace_headers

_FILE_CACHE_LOCK = threading.Lock()
_FILE_CACHE: dict[str, tuple[str, float, tuple[int, int, int]]] = {}
_FILE_STAT_TTL = 5.0
_MAX_TOKEN_CACHE_ENTRIES = 512


def _read_token_file(path: Path) -> str:
    """Read a K8s projected/SA token file with a short stat-backed cache (avoids disk I/O on every HTTP hop)."""
    key = str(path)
    now = time.monotonic()
    with _FILE_CACHE_LOCK:
        hit = _FILE_CACHE.get(key)
        if hit is not None and now < hit[1]:
            return hit[0]
    st = path.stat()
    sig = (st.st_ino, st.st_mtime_ns, st.st_size)
    with _FILE_CACHE_LOCK:
        hit = _FILE_CACHE.get(key)
        if hit is not None and hit[2] == sig:
            _FILE_CACHE[key] = (hit[0], now + _FILE_STAT_TTL, sig)
            return hit[0]
    text = path.read_text().strip()
    with _FILE_CACHE_LOCK:
        _FILE_CACHE[key] = (text, now + _FILE_STAT_TTL, sig)
    return text


def _unverified_jwt_exp(token: str) -> float | None:
    """Extract JWT ``exp`` solely to cap cache TTL (never trusted for authentication)."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        seg = parts[1]
        padded = seg + "=" * (-len(seg) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        exp = payload.get("exp") if isinstance(payload, dict) else None
        return float(exp) if isinstance(exp, (int, float)) else None
    except Exception:  # noqa: BLE001 - malformed/opaque tokens just fall back to default TTL
        return None


@dataclass(frozen=True)
class ServiceIdentity:
    name: str
    namespace: str | None = None


class ServiceAuthError(Exception):
    pass


class ServiceAuth:
    def __init__(self) -> None:
        self.mode = os.environ.get("CONCLAVE_SERVICE_AUTH", "static")
        self.static_token = os.environ.get("CONCLAVE_SERVICE_TOKEN", "dev-service-token")
        allowed = os.environ.get("CONCLAVE_ALLOWED_CALLERS", "")
        self.allowed = {a.strip() for a in allowed.split(",") if a.strip()}
        raw_ttl = os.environ.get("CONCLAVE_K8S_TOKEN_CACHE_TTL", "30").strip()
        try:
            self.k8s_cache_ttl = max(0.0, min(60.0, float(raw_ttl)))
        except ValueError:
            self.k8s_cache_ttl = 30.0
        self._lock = threading.Lock()
        self._token_cache: dict[str, tuple[ServiceIdentity, float]] = {}
        self._http_client: httpx.Client | None = None
        self._retired_clients: list[httpx.Client] = []
        self._ca_sig: tuple[int, int, int] | None = None
        self._ca_checked_at: float = 0.0
        ref = weakref.ref(self)
        atexit.register(lambda: (obj := ref()) is not None and obj.close())

    def clear_cache(self) -> None:
        with self._lock:
            self._token_cache.clear()

    def close(self) -> None:
        with self._lock:
            client, self._http_client = self._http_client, None
            retired, self._retired_clients = self._retired_clients, []
            self._ca_sig = None
        for c in ([client] if client is not None else []) + retired:
            with contextlib.suppress(Exception):
                c.close()

    def _get_k8s_client(self, ca_path: Path) -> httpx.Client:
        now = time.monotonic()
        with self._lock:
            if self._http_client is not None and (now - self._ca_checked_at) < 30.0:
                return self._http_client
        st = ca_path.stat()
        sig = (st.st_ino, st.st_mtime_ns, st.st_size)
        with self._lock:
            if self._http_client is not None and self._ca_sig == sig:
                self._ca_checked_at = now
                return self._http_client
            if self._http_client is not None:
                # Let in-flight threads finish on the rotated client instead of closing it out from under them.
                self._retired_clients.append(self._http_client)
                if len(self._retired_clients) > 4:
                    self._retired_clients = self._retired_clients[-4:]
            limits = httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=30.0)
            client = httpx.Client(verify=str(ca_path), timeout=5.0, limits=limits)
            self._http_client = client
            self._ca_sig = sig
            self._ca_checked_at = now
        return client

    def verify(self, authorization: str | None, service_name: str | None) -> ServiceIdentity:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise ServiceAuthError("missing bearer token")
        token = authorization.split(" ", 1)[1].strip()
        if self.mode == "static":
            if not hmac.compare_digest(token, self.static_token):
                raise ServiceAuthError("bad service token")
            return ServiceIdentity(service_name or "unknown")
        if self.mode == "k8s":
            return self._verify_k8s(token)
        raise ServiceAuthError(f"unknown CONCLAVE_SERVICE_AUTH mode {self.mode!r}")

    def _verify_k8s(self, token: str) -> ServiceIdentity:
        ttl = self.k8s_cache_ttl
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest() if ttl > 0 else ""
        if ttl > 0:
            now = time.monotonic()
            with self._lock:
                hit = self._token_cache.get(digest)
                if hit is not None:
                    if now < hit[1]:
                        return hit[0]
                    self._token_cache.pop(digest, None)
        identity = self._token_review(token)
        if ttl > 0:
            effective_ttl = ttl
            exp = _unverified_jwt_exp(token)
            if exp is not None:
                remaining = exp - time.time() - 1.0
                if remaining <= 0:
                    return identity
                effective_ttl = min(effective_ttl, remaining)
            expires_at = time.monotonic() + effective_ttl
            with self._lock:
                if len(self._token_cache) >= _MAX_TOKEN_CACHE_ENTRIES:
                    now = time.monotonic()
                    for k in [k for k, v in list(self._token_cache.items()) if now >= v[1]]:
                        self._token_cache.pop(k, None)
                    if len(self._token_cache) >= _MAX_TOKEN_CACHE_ENTRIES:
                        oldest = min(self._token_cache.items(), key=lambda kv: kv[1][1])[0]
                        self._token_cache.pop(oldest, None)
                self._token_cache[digest] = (identity, expires_at)
        return identity

    def _token_review(self, token: str) -> ServiceIdentity:
        sa_dir = Path("/var/run/secrets/kubernetes.io/serviceaccount")
        api = f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}"
        review = {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": token, "audiences": ["conclave-internal"]},
        }
        client = self._get_k8s_client(sa_dir / "ca.crt")
        resp = client.post(
            f"{api}/apis/authentication.k8s.io/v1/tokenreviews",
            json=review,
            headers={"Authorization": f"Bearer {_read_token_file(sa_dir / 'token')}"},
        )
        resp.raise_for_status()
        status = resp.json().get("status", {})
        if not status.get("authenticated"):
            raise ServiceAuthError("token review rejected the caller")
        username = status["user"]["username"]  # system:serviceaccount:<ns>:<name>
        _, _, namespace, name = username.split(":", 3)
        if self.allowed and f"{namespace}:{name}" not in self.allowed:
            raise ServiceAuthError(f"caller {namespace}:{name} is not allowed")
        return ServiceIdentity(name, namespace)


def outbound_headers(service_name: str) -> dict[str, str]:
    """Headers for calling another Conclave service, in either mode, including active W3C traceparent."""
    mode = os.environ.get("CONCLAVE_SERVICE_AUTH", "static")
    if mode == "k8s":
        token = _read_token_file(Path(os.environ.get("CONCLAVE_PROJECTED_TOKEN", "/var/run/secrets/conclave/token")))
    else:
        token = os.environ.get("CONCLAVE_SERVICE_TOKEN", "dev-service-token")
    return inject_trace_headers({"Authorization": f"Bearer {token}", "X-Conclave-Service": service_name})
