from __future__ import annotations

import secrets
import time

from opentelemetry.context import Context
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.id_generator import IdGenerator

from conclave_telemetry.span_safety import sanitize_readable_span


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
