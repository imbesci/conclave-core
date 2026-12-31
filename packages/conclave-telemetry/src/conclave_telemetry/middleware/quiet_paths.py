"""Pure-ASGI OpenTelemetry + structured HTTP/WebSocket observability middleware.

Works identically on FastAPI services (``session-svc``, ``policy-svc``, ``broker-svc``, ``crm-mock``) and
Starlette MCP Streamable HTTP apps (``store1-mcp``, ``docs-mcp``, ``crm-mcp``, ``actions-mcp``, ``sandbox-mcp``).

Responsibilities on every HTTP request:
1. Extract validated W3C ``traceparent`` (with AWS ALB ``X-Amzn-Trace-Id`` fallback) on trusted internal services.
2. Wrap the ASGI stack outermost (outside Starlette's ``ServerErrorMiddleware``) so even unhandled 500
   responses carry ``X-Trace-Id`` and ``traceparent`` headers.
3. Start a ``SpanKind.SERVER`` span with low-cardinality naming (``<METHOD> <http.route>`` or
   ``<METHOD> <unrouted>`` when unrouted) and content-free single-event error recording.
4. Distinguish cancelled requests (``CancelledError``) from HTTP 500 failures: mark ``conclave.cancelled``
   without setting ERROR status or 500 status code.
5. Suppress orphan DB spans on skipped idle poll endpoints when no inbound trace context is present.
6. Emit short ``WS <connect>`` spans for WebSockets and detach context before the long-lived socket/SSE loop.
"""

from __future__ import annotations

_DEFAULT_EXCLUDED_SPAN_PARTS = (
    "/healthz",
    "/readyz",
    "/live-stream",
    "/evictions/stream",
    "/v1/launches/claim",
    "/v1/approval-wakes/claim",
    "/v1/question-wakes/claim",
    "/v1/supervised",
    "/v1/file-text/claim",
    "/v1/reviews/claim",
    "/outbox",
)


_DEFAULT_QUIET_LOG_PATHS = frozenset(
    {
        "/healthz",
        "/readyz",
        "/v1/launches/claim",
        "/v1/approval-wakes/claim",
        "/v1/question-wakes/claim",
        "/v1/supervised",
        "/v1/file-text/claim",
        "/v1/reviews/claim",
    }
)


_LONG_LIVED_STREAM_PARTS = ("/live-stream", "/evictions/stream")


def _should_skip_span(path: str, excluded_parts: tuple[str, ...]) -> bool:
    return any(part and (path == part or path.endswith(part)) for part in excluded_parts)


def _is_long_lived_stream(path: str) -> bool:
    return any(path == part or path.endswith(part) for part in _LONG_LIVED_STREAM_PARTS)
