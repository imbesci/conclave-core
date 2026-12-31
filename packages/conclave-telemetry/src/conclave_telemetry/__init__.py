"""Conclave unified W3C OpenTelemetry tracing and structured JSON logging."""

from conclave_telemetry.formatters import ConclaveJsonFormatter, ConclavePrettyFormatter, configure_logging
from conclave_telemetry.log_context import bind_log_context, domain_context, get_log_context
from conclave_telemetry.logging import log_event
from conclave_telemetry.middleware.instrumenting import instrument_asgi_app
from conclave_telemetry.middleware.middleware import ObservabilityMiddleware
from conclave_telemetry.paths import format_xray_trace_id, normalize_path, sanitize_url
from conclave_telemetry.providers import ConclaveTracerProvider, XRayCompatibleIdGenerator
from conclave_telemetry.safe_keys import SAFE_DOMAIN_KEYS, SAFE_METRIC_KEYS
from conclave_telemetry.scrubbing import safe_error_summary, scrub_text, scrub_value
from conclave_telemetry.span_safety import sanitize_readable_span
from conclave_telemetry.spans import record_scrubbed_exception, start_span, suppress_tracing
from conclave_telemetry.trace_headers import (
    current_span_id,
    current_trace_headers,
    current_trace_id,
    extract_env_trace_context,
    extract_trace_context,
    inject_env_trace_context,
    inject_trace_headers,
    is_valid_traceparent,
    trace_id_from_traceparent,
    traceparent_for_span,
    with_extracted_context,
)
from conclave_telemetry.tracing import setup_telemetry, shutdown_telemetry

__all__ = [
    "SAFE_DOMAIN_KEYS",
    "SAFE_METRIC_KEYS",
    "ConclaveJsonFormatter",
    "ConclavePrettyFormatter",
    "ConclaveTracerProvider",
    "ObservabilityMiddleware",
    "XRayCompatibleIdGenerator",
    "bind_log_context",
    "configure_logging",
    "current_span_id",
    "current_trace_headers",
    "current_trace_id",
    "domain_context",
    "extract_env_trace_context",
    "extract_trace_context",
    "format_xray_trace_id",
    "get_log_context",
    "inject_env_trace_context",
    "inject_trace_headers",
    "instrument_asgi_app",
    "is_valid_traceparent",
    "log_event",
    "normalize_path",
    "record_scrubbed_exception",
    "safe_error_summary",
    "sanitize_readable_span",
    "sanitize_url",
    "scrub_text",
    "scrub_value",
    "setup_telemetry",
    "shutdown_telemetry",
    "start_span",
    "suppress_tracing",
    "trace_id_from_traceparent",
    "traceparent_for_span",
    "with_extracted_context",
]
