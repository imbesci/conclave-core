from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

from opentelemetry.sdk.trace import Span

from conclave_telemetry.paths import normalize_path, sanitize_url
from conclave_telemetry.spans import _SUPPRESS_NEXT_INJECT, _is_internal_url

_log = logging.getLogger("conclave.telemetry")


def _sanitize_httpx_span(span: Span, request: Any) -> None:
    try:
        raw_url = str(getattr(request, "url", "") or "")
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
    except Exception as exc:
        _log.debug("httpx span sanitization skipped: %s", type(exc).__name__)


def _clear_httpx_inject_flag(_span: Span, _request: Any, _response: Any) -> None:
    _SUPPRESS_NEXT_INJECT.set(False)


async def _sanitize_httpx_span_async(span: Span, request: Any) -> None:
    _sanitize_httpx_span(span, request)


async def _clear_httpx_inject_flag_async(_span: Span, _request: Any, _response: Any) -> None:
    _SUPPRESS_NEXT_INJECT.set(False)
