"""App factory shared by every Conclave Python service.

Telemetry follows the design's split: spans carry IDs and metadata only. Never put prompts, tool arguments or
results in span attributes; the OTel Collector also strips them as a second line of defence.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from conclave_db.service_auth import ServiceAuth, ServiceAuthError, ServiceIdentity
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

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


# Callers that face the internet get one corner of the internal APIs, whatever a route itself allows. Everything else
# trusts its caller to name the person acting, which is far more than a chat adapter needs.
_CONFINED = {"conclave-chat-adapter": "/v1/chat/"}
_Verified = Depends(require_service)


def _confined(request: Request, identity: ServiceIdentity = _Verified) -> ServiceIdentity:
    corner = _CONFINED.get(identity.name)
    if corner and not request.url.path.startswith(corner):
        raise HTTPException(status_code=403, detail=f"service {identity.name} is not authorized for this route")
    return identity


ServiceCaller = Depends(_confined)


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
# The services that run conversations. The data and sandbox servers work for one task at a time, so routes that act for
# a person or read a whole room never use plain ``ServiceCaller``.
_APP = (
    "edge:conclave-edge-api", "core:conclave-core", "agents:conclave-agents-worker", "agents:conclave-agents-api",
)
AppCaller = require_caller_roles(*_APP)


def require_app_caller(identity: ServiceIdentity) -> None:
    """For a route the data servers need too: only the app itself may name the person it reads for."""
    if _auth.mode == "k8s" and f"{identity.namespace}:{identity.name}" not in _APP:
        raise HTTPException(status_code=403, detail=f"service {identity.name} cannot read on a person's behalf")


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


MAX_JSON_DEPTH = 32
MAX_JSON_BODY_BYTES = 8 * 1024 * 1024


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant not permitted: {token}")


def _validate_json_tree(value: Any) -> str | None:
    """Reject NUL bytes, lone UTF-16 surrogates, non-finite floats, extreme depth (>32), and huge trees (B3/M4/M13)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    steps = 0
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            return f"JSON payload exceeds maximum nesting depth ({MAX_JSON_DEPTH})"
        steps += 1
        if steps > 100_000:
            return "JSON payload exceeds maximum complexity"
        if isinstance(cur, str):
            if "\x00" in cur:
                return "NUL bytes are not permitted in text fields"
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError:
                return "invalid Unicode surrogate in text field"
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                return "non-finite float (NaN/Infinity) is not permitted in JSON"
        elif isinstance(cur, dict):
            nd = depth + 1
            for k, v in cur.items():
                stack.append((k, nd))
                stack.append((v, nd))
        elif isinstance(cur, list):
            nd = depth + 1
            for item in cur:
                stack.append((item, nd))
    return None


class _JsonSafetyMiddleware:
    """Reject NUL bytes in path/query and NaN/Infinity, NUL, lone surrogates, or deep nesting (>32) in JSON bodies."""

    def __init__(self, asgi_app) -> None:
        self.app = asgi_app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        raw_path = unquote(scope.get("path", ""))
        raw_qs = unquote(scope.get("query_string", b"").decode("latin-1"))
        if "\x00" in raw_path or "\x00" in raw_qs:
            resp = JSONResponse({"detail": "NUL bytes are not permitted in request path or query"}, status_code=400)
            await resp(scope, receive, send)
            return
        if scope.get("method") not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return
        # Public webhook ingest enforces a 256 KB cap and parses/validates JSON only AFTER cryptographic auth (L3).
        if scope.get("path", "").startswith("/v1/events/ingest/"):
            await self.app(scope, receive, send)
            return
        ct_headers = [v for k, v in scope.get("headers", []) if k.lower() == b"content-type"]
        if len(ct_headers) > 1:
            resp = JSONResponse({"detail": "duplicate Content-Type header is not permitted"}, status_code=400)
            await resp(scope, receive, send)
            return
        ct = (ct_headers[0] if ct_headers else b"").decode("latin-1").split(";", 1)[0].strip().lower()
        if ct != "application/json" and not ct.endswith("+json"):
            await self.app(scope, receive, send)
            return
        chunks: list[bytes] = []
        total = 0
        more = True
        while more:
            msg = await receive()
            if msg.get("type") != "http.request":
                break
            part = msg.get("body", b"")
            if part:
                total += len(part)
                if total > MAX_JSON_BODY_BYTES:
                    resp = JSONResponse({"detail": "JSON request body exceeds 8 MB limit"}, status_code=413)
                    await resp(scope, receive, send)
                    return
                chunks.append(part)
            more = bool(msg.get("more_body", False))
        raw = b"".join(chunks)
        if raw:
            try:
                parsed = json.loads(raw, parse_constant=_reject_json_constant)
            except (ValueError, RecursionError) as exc:
                if isinstance(exc, json.JSONDecodeError):
                    pass  # Let FastAPI return standard 422 json_invalid
                else:
                    resp = JSONResponse({"detail": str(exc) or "invalid JSON payload"}, status_code=400)
                    await resp(scope, receive, send)
                    return
            else:
                err = _validate_json_tree(parsed)
                if err:
                    resp = JSONResponse({"detail": err}, status_code=400)
                    await resp(scope, receive, send)
                    return

        sent = False

        async def _replay_receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": raw, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, _replay_receive, send)


def _scrub_surrogates(val: Any) -> Any:
    if isinstance(val, str):
        return val.encode("utf-8", errors="backslashreplace").decode("utf-8")
    if isinstance(val, dict):
        return {_scrub_surrogates(k): _scrub_surrogates(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_surrogates(x) for x in val]
    if isinstance(val, tuple):
        return tuple(_scrub_surrogates(x) for x in val)
    return val


_SENSITIVE_FIELDS = frozenset({"api_key", "secret", "password", "token", "signing_secret"})
_SENSITIVE_PATH_PARTS = ("provider-secrets", "/auth/", "/scim/", "channel-bindings")


def _redact_validation_errors(errs: Any, path: str = "") -> Any:
    if not isinstance(errs, list):
        return errs
    sensitive_route = any(part in path for part in _SENSITIVE_PATH_PARTS)
    out = []
    for err in errs:
        if isinstance(err, dict):
            loc = err.get("loc") or ()
            is_body_root = tuple(str(p).lower() for p in loc) == ("body",)
            if (
                sensitive_route
                or is_body_root
                or any(str(part).lower() in _SENSITIVE_FIELDS for part in loc)
            ):
                err = {k: ("[REDACTED]" if k == "input" else v) for k, v in err.items()}
            elif isinstance(err.get("input"), dict):
                err = {
                    **err,
                    "input": {
                        k: ("[REDACTED]" if str(k).lower() in _SENSITIVE_FIELDS else v)
                        for k, v in err["input"].items()
                    },
                }
        out.append(err)
    return out


def create_app(name: str, *, ready: Callable[[], object] | None = None, **kwargs) -> FastAPI:
    """``ready`` raises while the service can't work yet. It is asked until it succeeds once: a new release that can't
    reach its database never replaces the old pods, and a busy or restarting database doesn't take every pod out."""
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(levelname)s %(message)s"
    )
    app = FastAPI(title=name, **kwargs)
    app.add_middleware(_JsonSafetyMiddleware)
    started = threading.Event()

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request, exc: RequestValidationError):
        errs = _redact_validation_errors(
            _scrub_surrogates(jsonable_encoder(_scrub_surrogates(exc.errors()))),
            path=str(request.url.path),
        )
        if any(isinstance(e, dict) and e.get("type") == "string_unicode" for e in errs):
            return JSONResponse({"detail": "invalid unicode surrogate in request body"}, status_code=400)
        return JSONResponse({"detail": errs}, status_code=422)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"ok": True, "service": name}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        if ready is not None and not started.is_set():
            try:
                ready()
            except Exception as exc:  # noqa: BLE001 - any failure means not ready
                log.warning("%s is not ready: %s", name, type(exc).__name__)
                return JSONResponse({"ok": False}, status_code=503)
            started.set()
        return {"ok": True}

    _setup_tracing(app, name)
    return app


__all__ = [
    "AppCaller",
    "EdgeOrCoreCaller",
    "PrincipalHeader",
    "ServiceCaller",
    "ServiceIdentity",
    "create_app",
    "new_id",
    "optional_principal",
    "require_app_caller",
    "require_caller_roles",
    "require_service",
    "resolve_principal",
]
