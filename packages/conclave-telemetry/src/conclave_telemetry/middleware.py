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

import logging
import time
from collections.abc import Iterable
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.context import _SUPPRESS_INSTRUMENTATION_KEY, Context
from opentelemetry.trace import SpanKind, StatusCode

from conclave_telemetry.log_context import domain_context
from conclave_telemetry.logging import log_event
from conclave_telemetry.paths import normalize_path
from conclave_telemetry.spans import record_scrubbed_exception
from conclave_telemetry.trace_headers import (
    current_trace_headers,
    current_trace_id,
    extract_trace_context,
    traceparent_for_span,
)

http_log = logging.getLogger("conclave.http")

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


def _headers_dict(scope: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_k, raw_v in scope.get("headers") or ():
        k = raw_k.decode("latin-1").lower()
        v = raw_v.decode("latin-1")
        out[k] = v
    return out


def _peer_ip(scope: dict[str, Any]) -> str | None:
    """Return direct peer socket IP (never trusting spoofable X-Forwarded-For)."""
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client:
        return str(client[0])
    return None


def _resolve_route(scope: dict[str, Any]) -> str | None:
    route = scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return None


def _should_skip_span(path: str, excluded_parts: tuple[str, ...]) -> bool:
    return any(part and (path == part or path.endswith(part)) for part in excluded_parts)


def _is_long_lived_stream(path: str) -> bool:
    return any(path == part or path.endswith(part) for part in _LONG_LIVED_STREAM_PARTS)


def _inject_response_trace_headers(
    headers: list[tuple[bytes, bytes]],
    trace_id: str | None,
    traceparent: str | None,
) -> list[tuple[bytes, bytes]]:
    if not trace_id and not traceparent:
        return headers
    existing_lower = {k.lower() for k, _ in headers}
    updated = list(headers)
    if trace_id and b"x-trace-id" not in existing_lower:
        updated.append((b"x-trace-id", trace_id.encode("ascii")))
    if traceparent and b"traceparent" not in existing_lower:
        updated.append((b"traceparent", traceparent.encode("ascii")))

    for idx, (k, v) in enumerate(updated):
        if k.lower() == b"access-control-expose-headers":
            val = v.decode("latin-1")
            parts = [p.strip() for p in val.split(",") if p.strip()]
            lower_parts = {p.lower() for p in parts}
            for needed in ("X-Trace-Id", "traceparent"):
                if needed.lower() not in lower_parts:
                    parts.append(needed)
            updated[idx] = (k, ", ".join(parts).encode("latin-1"))
            break
    return updated


class ObservabilityMiddleware:
    """Unified W3C tracing, response header propagation, and structured access logging ASGI middleware."""

    def __init__(
        self,
        app: Any,
        *,
        service_name: str,
        excluded_span_paths: Iterable[str] = _DEFAULT_EXCLUDED_SPAN_PARTS,
        quiet_log_paths: Iterable[str] = _DEFAULT_QUIET_LOG_PATHS,
        log_requests: bool = True,
    ) -> None:
        self.app = app
        self.service_name = service_name
        self.excluded_span_paths = tuple(excluded_span_paths)
        self.quiet_log_paths = frozenset(quiet_log_paths)
        self.log_requests = log_requests
        self._tracer = trace.get_tracer("conclave.asgi")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type == "http":
            await self._handle_http(scope, receive, send)
        elif scope_type == "websocket":
            await self._handle_websocket(scope, receive, send)
        else:
            await self.app(scope, receive, send)

    async def _handle_websocket(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = _headers_dict(scope)
        parent_ctx = extract_trace_context(headers)
        norm_path = normalize_path(str(scope.get("path", "/")))
        caller = headers.get("x-conclave-service")
        t0 = time.perf_counter()

        with (
            self._tracer.start_as_current_span(
                "WS <connect>",
                context=parent_ctx,
                kind=SpanKind.SERVER,
                attributes={
                    "conclave.service": self.service_name,
                    **({"conclave.caller_service": caller} if caller else {}),
                },
                record_exception=False,
                set_status_on_exception=False,
            ),
            domain_context(service=self.service_name, caller_service=caller),
        ):
            if self.log_requests:
                log_event(
                    http_log,
                    logging.INFO,
                    "ws.connect",
                    f"WS {norm_path}",
                    http={"method": "WS", "path": norm_path, "peer_ip": _peer_ip(scope)},
                )

        clean_token = otel_context.attach(Context())
        try:
            with domain_context(service=self.service_name, caller_service=caller):
                await self.app(scope, receive, send)
        finally:
            if self.log_requests:
                dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                log_event(
                    http_log,
                    logging.INFO,
                    "ws.disconnect",
                    f"WS {norm_path} closed ({dur_ms}ms)",
                    http={"method": "WS", "path": norm_path, "duration_ms": dur_ms},
                )
            otel_context.detach(clean_token)

    async def _handle_http(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = _headers_dict(scope)
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        caller = headers.get("x-conclave-service")
        parent_ctx = extract_trace_context(headers)
        skip_span = _should_skip_span(path, self.excluded_span_paths)
        t0 = time.perf_counter()
        status_code: int | None = None
        exc_raised: Exception | None = None
        cancelled = False

        if skip_span:
            long_lived = _is_long_lived_stream(path)
            token = otel_context.attach(parent_ctx)
            tid = current_trace_id()
            tp = current_trace_headers().get("traceparent")
            if long_lived:
                otel_context.detach(token)
                token = otel_context.attach(
                    otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, True, Context())
                )
            elif tid is None:
                otel_context.detach(token)
                token = otel_context.attach(
                    otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, True, Context())
                )

            async def _send_passthrough(message: dict[str, Any]) -> None:
                nonlocal status_code
                if message.get("type") == "http.response.start":
                    status_code = int(message.get("status", 200))
                    message = {
                        **message,
                        "headers": _inject_response_trace_headers(
                            list(message.get("headers") or ()), tid, tp
                        ),
                    }
                await send(message)

            try:
                with domain_context(service=self.service_name, caller_service=caller):
                    await self.app(scope, receive, _send_passthrough)
            except Exception as exc:
                exc_raised = exc
                raise
            except BaseException:
                cancelled = True
                raise
            finally:
                dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                effective_status = (
                    status_code if status_code is not None else (500 if exc_raised is not None else None)
                )
                if self.log_requests and (
                    path not in self.quiet_log_paths
                    or (effective_status is not None and effective_status >= 400)
                    or exc_raised is not None
                ):
                    self._emit_http_log(
                        scope,
                        method,
                        _resolve_route(scope),
                        effective_status,
                        dur_ms,
                        exc_raised,
                        cancelled=cancelled,
                        long_lived=long_lived,
                    )
                otel_context.detach(token)
            return

        span_attrs: dict[str, Any] = {
            "http.request.method": method,
            "conclave.service": self.service_name,
        }
        if caller:
            span_attrs["conclave.caller_service"] = caller
        server = scope.get("server")
        if isinstance(server, (tuple, list)) and server:
            span_attrs["server.address"] = str(server[0])
            if len(server) > 1 and isinstance(server[1], int):
                span_attrs["server.port"] = server[1]

        with self._tracer.start_as_current_span(
            method,
            context=parent_ctx,
            kind=SpanKind.SERVER,
            attributes=span_attrs,
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            tid = current_trace_id()
            tp = traceparent_for_span(span)

            async def _send_wrapped(message: dict[str, Any]) -> None:
                nonlocal status_code
                if message.get("type") == "http.response.start":
                    status_code = int(message.get("status", 200))
                    message = {
                        **message,
                        "headers": _inject_response_trace_headers(
                            list(message.get("headers") or ()), tid, tp
                        ),
                    }
                await send(message)

            with domain_context(service=self.service_name, caller_service=caller):
                try:
                    await self.app(scope, receive, _send_wrapped)
                except Exception as exc:
                    exc_raised = exc
                    record_scrubbed_exception(span, exc)
                    raise
                except BaseException:
                    cancelled = True
                    span.set_attribute("conclave.cancelled", True)
                    raise
                finally:
                    route = _resolve_route(scope)
                    if route:
                        span.set_attribute("http.route", route)
                        span.set_attribute("url.path", route)
                        span.update_name(f"{method} {route}")
                    else:
                        span.update_name(f"{method} <unrouted>")
                    effective_status = (
                        status_code if status_code is not None else (500 if exc_raised is not None else None)
                    )
                    if effective_status is not None:
                        span.set_attribute("http.response.status_code", effective_status)
                        if effective_status >= 500 and exc_raised is None and not cancelled:
                            span.set_status(StatusCode.ERROR, f"HTTP {effective_status}")
                    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if self.log_requests and (
                        path not in self.quiet_log_paths
                        or (effective_status is not None and effective_status >= 400)
                        or exc_raised is not None
                    ):
                        self._emit_http_log(
                            scope,
                            method,
                            route,
                            effective_status,
                            dur_ms,
                            exc_raised,
                            cancelled=cancelled,
                        )

    def _emit_http_log(
        self,
        scope: dict[str, Any],
        method: str,
        route: str | None,
        status_code: int | None,
        dur_ms: float,
        exc_raised: Exception | None,
        *,
        cancelled: bool = False,
        long_lived: bool = False,
    ) -> None:
        logged_path = route or "<unrouted>"
        if cancelled:
            http_info: dict[str, Any] = {
                "method": method,
                "path": logged_path,
                "cancelled": True,
                "duration_ms": dur_ms,
            }
            if status_code is not None:
                http_info["status"] = status_code
            if route:
                http_info["route"] = route
            ip = _peer_ip(scope)
            if ip:
                http_info["peer_ip"] = ip
            http_log.log(
                logging.INFO,
                f"{method} {logged_path} cancelled ({dur_ms}ms)",
                extra={"event": "http.request.cancelled", "http": http_info},
            )
            return

        code = status_code if status_code is not None else 500
        if exc_raised is not None or code >= 500:
            lvl = logging.ERROR
        elif code >= 400 or (not long_lived and dur_ms >= 2000.0):
            lvl = logging.WARNING
        else:
            lvl = logging.INFO
        http_info = {
            "method": method,
            "path": logged_path,
            "status": code,
            "duration_ms": dur_ms,
        }
        if route:
            http_info["route"] = route
        ip = _peer_ip(scope)
        if ip:
            http_info["peer_ip"] = ip
        http_log.log(
            lvl,
            f"{method} {logged_path} -> {code} ({dur_ms}ms)",
            exc_info=(type(exc_raised), exc_raised, exc_raised.__traceback__) if exc_raised else None,
            extra={"event": "http.request", "http": http_info},
        )


def instrument_asgi_app(
    app: Any,
    *,
    service_name: str,
    excluded_span_paths: Iterable[str] = _DEFAULT_EXCLUDED_SPAN_PARTS,
    quiet_log_paths: Iterable[str] = _DEFAULT_QUIET_LOG_PATHS,
    log_requests: bool = True,
) -> Any:
    """Attach ``ObservabilityMiddleware`` outermost on a FastAPI or Starlette ASGI app.

    Wrapping ``build_middleware_stack`` places ``ObservabilityMiddleware`` outside Starlette's
    ``ServerErrorMiddleware`` so even unhandled 500 responses always receive ``X-Trace-Id`` & ``traceparent``.
    """
    if getattr(app, "_conclave_obs_wrapped", False):
        return app

    native_cfg = getattr(app, "_telemetry", None)
    if isinstance(native_cfg, dict):
        native_cfg["tracing"] = False
        native_cfg["operation_spans"] = False
        native_cfg["logs"] = False
        native_cfg["metrics"] = False

    if hasattr(app, "build_middleware_stack"):
        orig_build = app.build_middleware_stack

        def _wrapped_build() -> Any:
            return ObservabilityMiddleware(
                orig_build(),
                service_name=service_name,
                excluded_span_paths=excluded_span_paths,
                quiet_log_paths=quiet_log_paths,
                log_requests=log_requests,
            )

        app.build_middleware_stack = _wrapped_build
        app.middleware_stack = None
        app._conclave_obs_wrapped = True
        return app

    return ObservabilityMiddleware(
        app,
        service_name=service_name,
        excluded_span_paths=excluded_span_paths,
        quiet_log_paths=quiet_log_paths,
        log_requests=log_requests,
    )
