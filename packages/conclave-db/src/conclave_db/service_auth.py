"""Service-to-service authentication for internal APIs.

Two modes, chosen by ``CONCLAVE_SERVICE_AUTH``:

* ``static`` (local development): callers send ``Authorization: Bearer $CONCLAVE_SERVICE_TOKEN`` and name
  themselves in ``X-Conclave-Service``.
* ``k8s`` (EKS): callers send their projected service-account token (audience ``conclave-internal``). We verify it
  with the Kubernetes TokenReview API and take the identity from the service account, so no shared secret
  exists anywhere. Only service accounts listed in ``CONCLAVE_ALLOWED_CALLERS`` (namespace:name,...) pass.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass
from pathlib import Path

import httpx
from conclave_telemetry import inject_trace_headers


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

    def verify(self, authorization: str | None, service_name: str | None) -> ServiceIdentity:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise ServiceAuthError("missing bearer token")
        token = authorization.split(" ", 1)[1].strip()
        if self.mode == "static":
            if not hmac.compare_digest(token, self.static_token):
                raise ServiceAuthError("bad service token")
            return ServiceIdentity(service_name or "unknown")
        if self.mode == "k8s":
            return self._token_review(token)
        raise ServiceAuthError(f"unknown CONCLAVE_SERVICE_AUTH mode {self.mode!r}")

    def _token_review(self, token: str) -> ServiceIdentity:
        sa_dir = Path("/var/run/secrets/kubernetes.io/serviceaccount")
        api = f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}"
        review = {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": token, "audiences": ["conclave-internal"]},
        }
        resp = httpx.post(
            f"{api}/apis/authentication.k8s.io/v1/tokenreviews",
            json=review,
            headers={"Authorization": f"Bearer {(sa_dir / 'token').read_text()}"},
            verify=str(sa_dir / "ca.crt"),
            timeout=5,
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
        token = Path(os.environ.get("CONCLAVE_PROJECTED_TOKEN", "/var/run/secrets/conclave/token")).read_text().strip()
    else:
        token = os.environ.get("CONCLAVE_SERVICE_TOKEN", "dev-service-token")
    return inject_trace_headers({"Authorization": f"Bearer {token}", "X-Conclave-Service": service_name})
