"""Core OpenTelemetry tracing setup, W3C Trace Context propagation, X-Ray IDs, and span sanitization.

Design guarantees:
- **Always active**: A real ``ConclaveTracerProvider`` is always configured (even when
  ``OTEL_EXPORTER_OTLP_ENDPOINT`` is unset) so W3C ``traceparent`` generation, propagation, ``X-Trace-Id``
  headers, DB ``trace_id`` columns, and log-to-trace correlation work identically in dev, tests, and prod.
- **OTLP export when configured**: Attaches ``BatchSpanProcessor(OTLPSpanExporter(timeout=1))`` whenever
  ``OTEL_EXPORTER_OTLP_ENDPOINT`` is set, with fast shutdown flush via ``atexit``.
- **AWS X-Ray + W3C dual compatibility**: Generates 128-bit W3C trace IDs whose top 32 bits are Unix epoch
  seconds — compliant with W3C Trace Context (Tempo/Grafana/Jaeger) AND natively accepted by AWS X-Ray.
- **Traceparent-only propagation**: Uses ``TraceContextTextMapPropagator`` without ``W3CBaggagePropagator``
  and drops untrusted ``tracestate``/``baggage`` so callers cannot smuggle arbitrary payloads across services.
- **Zero-content telemetry**: ``ConclaveTracerProvider`` wraps every ``SpanProcessor`` in a sanitizer that
  strips query strings/credentials/webhook secrets from URLs, drops raw SQL ``db.statement`` predicates,
  drops raw exception stacktraces, and scrubs secret patterns before any span leaves the process.
"""

from __future__ import annotations

import atexit
import contextvars
import logging
import os
import re
import secrets
import threading
import time
from collections.abc import Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

from opentelemetry import context as otel_context
from opentelemetry import propagate, trace
from opentelemetry.context import _SUPPRESS_INSTRUMENTATION_KEY, Context
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, Span, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.id_generator import IdGenerator
from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased, Sampler, TraceIdRatioBased
from opentelemetry.trace import SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from .logging import (
    SAFE_DOMAIN_KEYS,
    configure_logging,
    domain_context,
    normalize_path,
    sanitize_url,
    scrub_text,
    scrub_value,
)

_INIT_LOCK = threading.Lock()
_PROVIDER: TracerProvider | None = None
_OTLP_ATTACHED = False
_HTTPX_INSTRUMENTED = False
_PSYCOPG_INSTRUMENTED = False
_BOTOCORE_INSTRUMENTED = False
_ATEXIT_REGISTERED = False
_log = logging.getLogger("conclave.telemetry")

# AWS ALB / X-Ray header format: Root=1-<8-hex-epoch>-<24-hex-rand>[;Parent=<16-hex>][;Sampled=<0|1>]
_AMZN_TRACE_RE = re.compile(
    r"Root=1-([0-9a-fA-F]{8})-([0-9a-fA-F]{24})(?:;Parent=([0-9a-fA-F]{16}))?(?:;Sampled=([01]))?"
)
_W3C_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
_SQL_VERB_RE = re.compile(r"^\s*(?:/\*.*?\*/\s*)*([A-Za-z]+)", re.DOTALL)

_URL_ATTR_KEYS = frozenset({"http.url", "url.full"})
_PATH_ATTR_KEYS = frozenset({"url.path", "http.target"})
_ALLOWED_GEN_AI_KEYS = frozenset({"gen_ai.tool.name"})
_DROP_SPAN_ATTR_KEYS = frozenset({"url.query", "db.statement", "db.query.text", "http.request.body", "http.response.body"})
_DROP_EVENT_ATTR_KEYS = frozenset({"exception.message", "exception.stacktrace"})
_SAFE_STATUS_DESC_RE = re.compile(r"^(?:HTTP \d{3}|[A-Za-z_][A-Za-z0-9_.]*)$")
_EXC_TYPE_PREFIX_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*Error|[A-Za-z_][A-Za-z0-9_.]*Exception|[A-Za-z_][A-Za-z0-9_.]*Violation|[A-Za-z_][A-Za-z0-9_.]*Failure)\s*:")


class XRayCompatibleIdGenerator(IdGenerator):
    """Generates 128-bit W3C trace IDs with a 32-bit Unix epoch prefix for AWS X-Ray compatibility."""

    def generate_span_id(self) -> int:
        span_id = secrets.randbits(64)
        while span_id == 0:
            span_id = secrets.randbits(64)
        return span_id

    def generate_trace_id(self) -> int:
        ts = int(time.time()) & 0xFFFFFFFF
        rand = secrets.randbits(96)
        while rand == 0:
            rand = secrets.randbits(96)
        return (ts << 96) | rand


def _sql_operation_verb(stmt: str) -> str:
    m = _SQL_VERB_RE.match(stmt or "")
    if not m:
        return "SQL"
    verb = m.group(1).upper()
    if verb in ("SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "SET", "CREATE", "ALTER", "DROP"):
        return verb
    return "SQL"


def _sanitize_status_description(desc: str) -> str:
    """Allow only safe fixed status strings (exception type name or ``HTTP 5xx``) on exported spans."""
    s = desc.strip()
    if not s:
        return ""
    if _SAFE_STATUS_DESC_RE.fullmatch(s):
        return s
    m = _EXC_TYPE_PREFIX_RE.match(s)
    if m:
        return m.group(1)
    return "Error"


def sanitize_readable_span(span: ReadableSpan) -> ReadableSpan:
    """Return a sanitized ``ReadableSpan`` safe for export to Tempo, X-Ray, or any OTel collector."""
    raw_attrs = span.attributes or {}
    clean_attrs: dict[str, Any] = {}
    inferred_db_op: str | None = None

    for k, v in raw_attrs.items():
        if k in ("db.statement", "db.query.text"):
            if isinstance(v, str) and not inferred_db_op:
                inferred_db_op = _sql_operation_verb(v)
            continue
        if k in _DROP_SPAN_ATTR_KEYS or (k.startswith("gen_ai.") and k not in _ALLOWED_GEN_AI_KEYS):
            continue
        if k in _URL_ATTR_KEYS and isinstance(v, str):
            clean_attrs[k] = sanitize_url(v)
            continue
        if k in _PATH_ATTR_KEYS and isinstance(v, str):
            clean_attrs[k] = normalize_path(v)
            continue
        cleaned = scrub_value(v, k)
        if isinstance(cleaned, (bool, int, float, str)):
            clean_attrs[k] = cleaned
        elif isinstance(cleaned, (list, tuple)) and all(isinstance(x, (bool, int, float, str)) for x in cleaned):
            clean_attrs[k] = tuple(cleaned)

    if inferred_db_op and "db.operation" not in clean_attrs and "db.operation.name" not in clean_attrs:
        clean_attrs["db.operation"] = inferred_db_op

    clean_events: list[Event] = []
    for ev in span.events or ():
        ev_attrs: dict[str, Any] = {}
        for ek, ev_val in (ev.attributes or {}).items():
            if ek in _DROP_EVENT_ATTR_KEYS or (ek.startswith("gen_ai.") and ek not in _ALLOWED_GEN_AI_KEYS):
                continue
            cleaned = scrub_value(ev_val, ek)
            if isinstance(cleaned, (bool, int, float, str)):
                ev_attrs[ek] = cleaned[:500] if isinstance(cleaned, str) else cleaned
        clean_events.append(Event(name=ev.name, attributes=ev_attrs, timestamp=ev.timestamp))

    status = span.status
    if status and status.status_code == StatusCode.ERROR:
        safe_desc = _sanitize_status_description(status.description or "")
        if safe_desc != status.description:
            status = Status(status_code=status.status_code, description=safe_desc)
    elif status and status.description:
        clean_desc = scrub_text(status.description)[:250]
        if clean_desc != status.description:
            status = Status(status_code=status.status_code, description=clean_desc)

    return ReadableSpan(
        name=scrub_text(span.name),
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=clean_attrs,
        events=tuple(clean_events),
        links=span.links,
        kind=span.kind,
        status=status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class _SanitizingProcessorWrapper(SpanProcessor):
    """Wraps any ``SpanProcessor`` so every finished span is sanitized before processing or export."""

    def __init__(self, inner: SpanProcessor) -> None:
        self._inner = inner

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        self._inner.on_start(span, parent_context)

    def on_end(self, span: ReadableSpan) -> None:
        self._inner.on_end(sanitize_readable_span(span))

    def shutdown(self) -> None:
        self._inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._inner.force_flush(timeout_millis)


class ConclaveTracerProvider(TracerProvider):
    """TracerProvider that guarantees every attached ``SpanProcessor`` receives sanitized spans."""

    def add_span_processor(self, span_processor: SpanProcessor) -> None:
        if not isinstance(span_processor, _SanitizingProcessorWrapper):
            span_processor = _SanitizingProcessorWrapper(span_processor)
        super().add_span_processor(span_processor)


def _normalize_carrier(carrier: Mapping[str, Any] | None) -> dict[str, str]:
    """Extract only validated W3C ``traceparent`` (or ALB ``X-Amzn-Trace-Id`` fallback); drops tracestate/baggage."""
    if not carrier:
        return {}
    out: dict[str, str] = {}
    for k, v in carrier.items():
        if v is None:
            continue
        lk = str(k).lower()
        if lk in ("traceparent", "x-amzn-trace-id"):
            val = str(v).strip()
            if val:
                out[lk] = val
    if "traceparent" in out and not is_valid_traceparent(out["traceparent"]):
        out.pop("traceparent", None)
    # Convert AWS ALB X-Amzn-Trace-Id to W3C traceparent only if no valid W3C traceparent was supplied.
    if "traceparent" not in out and "x-amzn-trace-id" in out:
        m = _AMZN_TRACE_RE.search(out["x-amzn-trace-id"])
        if m:
            trace_id = (m.group(1) + m.group(2)).lower()
            parent_id = (m.group(3) or f"{secrets.randbits(64):016x}").lower()
            if parent_id == "0000000000000000":
                parent_id = f"{secrets.randbits(64):016x}"
            flags = "01" if (m.group(4) or "1") == "1" else "00"
            if trace_id != "0" * 32:
                out["traceparent"] = f"00-{trace_id}-{parent_id}-{flags}"
    out.pop("x-amzn-trace-id", None)
    return out


def is_valid_traceparent(value: str | None) -> bool:
    if not value:
        return False
    m = _W3C_TRACEPARENT_RE.match(value.strip().lower())
    if not m:
        return False
    return m.group(1) != "0" * 32 and m.group(2) != "0" * 16


def trace_id_from_traceparent(value: str | None) -> str | None:
    if not value:
        return None
    m = _W3C_TRACEPARENT_RE.match(value.strip().lower())
    if not m or m.group(1) == "0" * 32:
        return None
    return m.group(1)


def traceparent_for_span(span: Span | None) -> str | None:
    if span is None:
        return None
    sc = span.get_span_context()
    if not sc or not sc.is_valid:
        return None
    return f"00-{sc.trace_id:032x}-{sc.span_id:016x}-{int(sc.trace_flags):02x}"


def current_trace_id() -> str | None:
    span = trace.get_current_span()
    if span is None:
        return None
    sc = span.get_span_context()
    if not sc or not sc.is_valid:
        return None
    return f"{sc.trace_id:032x}"


def current_span_id() -> str | None:
    span = trace.get_current_span()
    if span is None:
        return None
    sc = span.get_span_context()
    if not sc or not sc.is_valid:
        return None
    return f"{sc.span_id:016x}"


def current_trace_headers() -> dict[str, str]:
    carrier: dict[str, str] = {}
    propagate.inject(carrier)
    tp = carrier.get("traceparent")
    return {"traceparent": tp} if tp else {}


def inject_trace_headers(headers: MutableMapping[str, str] | None = None) -> dict[str, str]:
    """Return a copy of ``headers`` enriched with active W3C ``traceparent``."""
    out: dict[str, str] = dict(headers) if headers else {}
    existing_lower = {k.lower() for k in out}
    tp = current_trace_headers().get("traceparent")
    if tp and "traceparent" not in existing_lower:
        out["traceparent"] = tp
    return out


def extract_trace_context(carrier: Mapping[str, Any] | None) -> Context:
    """Extract W3C ``traceparent`` (or AWS ALB ``X-Amzn-Trace-Id`` fallback) into a fresh OTel Context."""
    normalized = _normalize_carrier(carrier)
    if not normalized:
        return Context()
    return propagate.extract(normalized, context=Context())


def inject_env_trace_context(env: MutableMapping[str, str] | None = None) -> dict[str, str]:
    """Return a copy of ``env`` enriched with ``TRACEPARENT`` for trusted internal child subprocesses."""
    out: dict[str, str] = dict(env) if env is not None else {}
    tp = current_trace_headers().get("traceparent")
    if tp:
        out["TRACEPARENT"] = tp
    return out


def extract_env_trace_context(env: Mapping[str, str] | None = None) -> Context:
    """Extract W3C Trace Context from subprocess environment variable ``TRACEPARENT``."""
    source = env if env is not None else os.environ
    tp = source.get("TRACEPARENT")
    if not tp:
        return Context()
    return extract_trace_context({"traceparent": tp})


@contextmanager
def with_extracted_context(carrier: Mapping[str, Any] | None) -> Iterator[Context]:
    """Attach trace context extracted from HTTP headers, MCP ``_meta``, DB row, or env vars."""
    ctx = extract_trace_context(carrier)
    token = otel_context.attach(ctx)
    try:
        yield ctx
    finally:
        otel_context.detach(token)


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
    base_ctx = extract_trace_context(parent_carrier) if parent_carrier is not None else otel_context.get_current()
    # Explicit traced work clears any enclosing idle-poll suppression.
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


def _sanitize_httpx_span(span: Span, request: Any) -> None:
    try:
        raw_url = str(getattr(request, "url", "") or "")
        # Suppress W3C traceparent injection on external third-party hosts (called right before inject()).
        _SUPPRESS_NEXT_INJECT.set(bool(raw_url) and not _is_internal_url(raw_url))
        if span is None or not span.is_recording():
            return
        method = getattr(request, "method", "HTTP") or "HTTP"
        if isinstance(method, bytes):
            method = method.decode("latin-1", errors="replace")
        method = str(method).upper()
        if raw_url:
            clean = sanitize_url(raw_url)
            span.set_attribute("http.url", clean)
            span.set_attribute("url.full", clean)
            norm_path = normalize_path(urlsplit(raw_url).path or "/")
            span.update_name(f"{method} {norm_path}")
    except Exception as exc:  # noqa: BLE001
        _log.debug("httpx span sanitization skipped: %s", type(exc).__name__)


def _clear_httpx_inject_flag(_span: Span, _request: Any, _response: Any) -> None:
    _SUPPRESS_NEXT_INJECT.set(False)


async def _sanitize_httpx_span_async(span: Span, request: Any) -> None:
    _sanitize_httpx_span(span, request)


async def _clear_httpx_inject_flag_async(_span: Span, _request: Any, _response: Any) -> None:
    _SUPPRESS_NEXT_INJECT.set(False)


def _instrument_libraries(
    *,
    instrument_httpx: bool,
    instrument_psycopg: bool,
    instrument_botocore: bool,
) -> None:
    global _HTTPX_INSTRUMENTED, _PSYCOPG_INSTRUMENTED, _BOTOCORE_INSTRUMENTED

    if instrument_httpx and not _HTTPX_INSTRUMENTED:
        try:
            from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

            inst = HTTPXClientInstrumentor()
            if not inst.is_instrumented_by_opentelemetry:
                inst.instrument(
                    request_hook=_sanitize_httpx_span,
                    response_hook=_clear_httpx_inject_flag,
                    async_request_hook=_sanitize_httpx_span_async,
                    async_response_hook=_clear_httpx_inject_flag_async,
                )
            _HTTPX_INSTRUMENTED = True
        except ModuleNotFoundError:
            _log.debug("httpx instrumentation unavailable (module not installed)")
        except Exception as exc:  # noqa: BLE001
            _log.warning("httpx instrumentation failed: %s: %s", type(exc).__name__, exc)

    if instrument_psycopg and not _PSYCOPG_INSTRUMENTED:
        try:
            from opentelemetry.instrumentation.psycopg import PsycopgInstrumentor

            inst = PsycopgInstrumentor()
            if not inst.is_instrumented_by_opentelemetry:
                inst.instrument()
            _PSYCOPG_INSTRUMENTED = True
        except ModuleNotFoundError:
            _log.debug("psycopg instrumentation unavailable (module not installed)")
        except Exception as exc:  # noqa: BLE001
            _log.warning("psycopg instrumentation failed: %s: %s", type(exc).__name__, exc)

    if instrument_botocore and not _BOTOCORE_INSTRUMENTED:
        try:
            from opentelemetry.instrumentation.botocore import BotocoreInstrumentor

            inst = BotocoreInstrumentor()
            if not inst.is_instrumented_by_opentelemetry:
                inst.instrument()
            _BOTOCORE_INSTRUMENTED = True
        except ModuleNotFoundError:
            _log.debug("botocore instrumentation unavailable (module not installed)")
        except Exception as exc:  # noqa: BLE001
            _log.warning("botocore instrumentation failed: %s: %s", type(exc).__name__, exc)


def _build_sampler() -> Sampler:
    mode = os.environ.get("OTEL_TRACES_SAMPLER", "parentbased_always_on").strip().lower()
    arg = os.environ.get("OTEL_TRACES_SAMPLER_ARG", "1.0").strip()
    try:
        ratio = max(0.0, min(1.0, float(arg)))
    except ValueError:
        ratio = 1.0
    if mode == "always_on":
        return ALWAYS_ON
    if mode == "traceidratio":
        return TraceIdRatioBased(ratio)
    if mode == "parentbased_traceidratio":
        return ParentBased(root=TraceIdRatioBased(ratio))
    return ParentBased(root=ALWAYS_ON)


def shutdown_telemetry(timeout_millis: int = 1500) -> None:
    """Flush and shut down the active OTel TracerProvider cleanly before process exit."""
    provider = _PROVIDER
    if provider is not None:
        try:
            provider.force_flush(timeout_millis=timeout_millis)
        except Exception as exc:  # noqa: BLE001
            _log.debug("telemetry flush skipped: %s", type(exc).__name__)
        try:
            provider.shutdown()
        except Exception as exc:  # noqa: BLE001
            _log.debug("telemetry shutdown skipped: %s", type(exc).__name__)


def setup_telemetry(
    default_service_name: str,
    *,
    instrument_httpx: bool = True,
    instrument_psycopg: bool = True,
    instrument_botocore: bool = True,
    setup_logging: bool = True,
    log_level: str | None = None,
) -> TracerProvider:
    """Initialize W3C tracing, library auto-instrumentation, and structured JSON logging.

    Safe to call multiple times (e.g. when integration tests boot multiple services in one process).
    Respects ``OTEL_SERVICE_NAME`` over ``default_service_name``.
    """
    global _PROVIDER, _OTLP_ATTACHED, _ATEXIT_REGISTERED

    service_name = os.environ.get("OTEL_SERVICE_NAME") or default_service_name

    with _INIT_LOCK:
        # TraceContext only (no W3CBaggagePropagator) and internal-host-gated outbound httpx injection.
        propagate.set_global_textmap(_ConclaveTraceparentPropagator())

        existing = trace.get_tracer_provider()
        if isinstance(existing, TracerProvider):
            provider = existing
            _PROVIDER = provider
        else:
            resource = Resource.create(
                {
                    "service.name": service_name,
                    "service.namespace": os.environ.get("OTEL_SERVICE_NAMESPACE", "conclave"),
                }
            )
            provider = ConclaveTracerProvider(
                resource=resource,
                sampler=_build_sampler(),
                id_generator=XRayCompatibleIdGenerator(),
            )
            trace.set_tracer_provider(provider)
            _PROVIDER = provider

        endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
        if endpoint and not _OTLP_ATTACHED:
            exporter = OTLPSpanExporter(timeout=1)
            provider.add_span_processor(
                BatchSpanProcessor(
                    exporter,
                    schedule_delay_millis=1000,
                    export_timeout_millis=1500,
                )
            )
            _OTLP_ATTACHED = True

        if not _ATEXIT_REGISTERED:
            atexit.register(shutdown_telemetry)
            _ATEXIT_REGISTERED = True

        _instrument_libraries(
            instrument_httpx=instrument_httpx,
            instrument_psycopg=instrument_psycopg,
            instrument_botocore=instrument_botocore,
        )

    if setup_logging:
        configure_logging(service_name, level=log_level)

    return provider
