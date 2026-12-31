from __future__ import annotations

import os
import re
import secrets
from collections.abc import Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import propagate, trace
from opentelemetry.context import Context
from opentelemetry.sdk.trace import Span

_AMZN_TRACE_RE = re.compile(
    r"Root=1-([0-9a-fA-F]{8})-([0-9a-fA-F]{24})(?:;Parent=([0-9a-fA-F]{16}))?(?:;Sampled=([01]))?"
)


_W3C_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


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
