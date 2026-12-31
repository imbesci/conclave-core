from __future__ import annotations

import contextvars
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.context import _SUPPRESS_INSTRUMENTATION_KEY, Context
from opentelemetry.sdk.trace import Span
from opentelemetry.trace import SpanKind, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from conclave_telemetry.log_context import domain_context
from conclave_telemetry.safe_keys import SAFE_DOMAIN_KEYS
from conclave_telemetry.scrubbing import scrub_value
from conclave_telemetry.trace_headers import extract_trace_context


@contextmanager
def suppress_tracing() -> Iterator[None]:
    """Suppress OpenTelemetry auto-instrumentation spans inside idle poll loops or internal GUC calls."""
    token = otel_context.attach(otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, True))
    try:
        yield
    finally:
        otel_context.detach(token)


_SUPPRESS_NEXT_INJECT: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "conclave_suppress_next_traceparent_inject", default=False
)


def _is_internal_url(raw_url: str) -> bool:
    """Return True only for internal/cluster/localhost hosts allowed to receive outbound ``traceparent``."""
    try:
        host = (urlsplit(raw_url).hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1") or "." not in host:
        return True
    return host.endswith((".internal", ".local", ".svc", ".cluster.local"))


class _ConclaveTraceparentPropagator(TraceContextTextMapPropagator):
    """W3C traceparent-only propagator that withholds injection on external third-party HTTP calls."""

    def inject(self, carrier: Any, context: Context | None = None, setter: Any = None) -> None:
        if _SUPPRESS_NEXT_INJECT.get():
            _SUPPRESS_NEXT_INJECT.set(False)
            return
        if setter is None:
            super().inject(carrier, context=context)
        else:
            super().inject(carrier, context=context, setter=setter)


def record_scrubbed_exception(span: Span, exc: Exception) -> None:
    """Record a content-free exception event (type + allowlisted code only) and ERROR status onto ``span``."""
    if not span.is_recording():
        return
    exc_type = type(exc).__name__
    attrs: dict[str, Any] = {"exception.type": exc_type}
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and sqlstate:
        attrs["db.sqlstate"] = sqlstate
    try:
        resp = getattr(exc, "response", None)
    except RuntimeError:
        resp = None
    if resp is not None and isinstance(getattr(resp, "status_code", None), int):
        attrs["http.response.status_code"] = resp.status_code
    span.add_event("exception", attrs)
    span.set_status(StatusCode.ERROR, exc_type)


@contextmanager
def start_span(
    name: str,
    *,
    span_kind: SpanKind = SpanKind.INTERNAL,
    attributes: Mapping[str, Any] | None = None,
    parent_carrier: Mapping[str, Any] | None = None,
    tracer_name: str = "conclave",
    **domain_fields: Any,
) -> Iterator[Span]:
    """Start a span (optionally rooted in ``parent_carrier``) and bind safe domain fields to logs & span."""
    if not isinstance(span_kind, SpanKind):
        raise TypeError(f"span_kind must be an opentelemetry.trace.SpanKind, got {type(span_kind).__name__}")
    tracer = trace.get_tracer(tracer_name)
    base_ctx = (
        extract_trace_context(parent_carrier) if parent_carrier is not None else otel_context.get_current()
    )
    ctx = otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, False, base_ctx)
    safe_attrs: dict[str, Any] = {}
    if attributes:
        for k, v in attributes.items():
            if v is not None:
                clean = scrub_value(v, k)
                if isinstance(clean, (bool, int, float, str)):
                    safe_attrs[k] = clean
    with (
        tracer.start_as_current_span(
            name,
            context=ctx,
            kind=span_kind,
            attributes=safe_attrs,
            record_exception=False,
            set_status_on_exception=False,
        ) as span,
        domain_context(**{k: v for k, v in domain_fields.items() if k in SAFE_DOMAIN_KEYS}),
    ):
        try:
            yield span
        except Exception as exc:
            record_scrubbed_exception(span, exc)
            raise
