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
import logging
import os
import threading

from opentelemetry import propagate, trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_ON, ParentBased, Sampler, TraceIdRatioBased

from conclave_telemetry.formatters import configure_logging
from conclave_telemetry.library_spans import (
    _clear_httpx_inject_flag,
    _clear_httpx_inject_flag_async,
    _sanitize_httpx_span,
    _sanitize_httpx_span_async,
)
from conclave_telemetry.providers import ConclaveTracerProvider, XRayCompatibleIdGenerator
from conclave_telemetry.spans import _ConclaveTraceparentPropagator

_INIT_LOCK = threading.Lock()


_PROVIDER: TracerProvider | None = None


_OTLP_ATTACHED = False


_HTTPX_INSTRUMENTED = False


_PSYCOPG_INSTRUMENTED = False


_BOTOCORE_INSTRUMENTED = False


_ATEXIT_REGISTERED = False


_log = logging.getLogger("conclave.telemetry")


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
        except Exception as exc:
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
        except Exception as exc:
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
        except Exception as exc:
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
        except Exception as exc:
            _log.debug("telemetry flush skipped: %s", type(exc).__name__)
        try:
            provider.shutdown()
        except Exception as exc:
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
