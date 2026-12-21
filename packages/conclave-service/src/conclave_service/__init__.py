"""App factory shared by every Conclave Python service.

Telemetry follows the design's split: spans carry IDs and metadata only. Never put prompts, tool arguments or
results in span attributes; the OTel Collector also strips them as a second line of defence.
"""

from __future__ import annotations

import logging
import os
import uuid

from conclave_db.service_auth import ServiceAuth, ServiceAuthError, ServiceIdentity
from fastapi import Depends, FastAPI, Header, HTTPException

log = logging.getLogger("conclave")
_auth = ServiceAuth()


def require_service(
    authorization: str | None = Header(default=None),
    x_conclave_service: str | None = Header(default=None),
) -> ServiceIdentity:
    try:
        return _auth.verify(authorization, x_conclave_service)
    except ServiceAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


ServiceCaller = Depends(require_service)


def require_caller_roles(*allowed_k8s_accounts: str):
    """Per-route service authorization: in k8s mode only listed ``namespace:serviceaccount`` callers pass."""
    allowed = set(allowed_k8s_accounts)

    def _dep(identity: ServiceIdentity = ServiceCaller) -> ServiceIdentity:
        if _auth.mode == "k8s":
            full = f"{identity.namespace}:{identity.name}"
            if full not in allowed:
                raise HTTPException(
                    status_code=403, detail=f"service {full} is not authorized for this route"
                )
        return identity

    return Depends(_dep)


EdgeOrCoreCaller = require_caller_roles("edge:conclave-edge-api", "core:conclave-core")


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


def _setup_tracing(app: FastAPI, name: str) -> None:
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not endpoint:
        return
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": name, "service.namespace": "conclave"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz")


def create_app(name: str, **kwargs) -> FastAPI:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(levelname)s %(message)s"
    )
    app = FastAPI(title=name, **kwargs)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"ok": True, "service": name}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> dict:
        return {"ok": True}

    _setup_tracing(app, name)
    return app


__all__ = [
    "EdgeOrCoreCaller",
    "ServiceCaller",
    "ServiceIdentity",
    "create_app",
    "new_id",
    "require_caller_roles",
    "require_service",
]
