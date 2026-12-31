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
from conclave_telemetry.middleware.quiet_paths import (
    _DEFAULT_EXCLUDED_SPAN_PARTS,
    _DEFAULT_QUIET_LOG_PATHS,
    _is_long_lived_stream,
    _should_skip_span,
)
from conclave_telemetry.middleware.request_facts import (
    _headers_dict,
    _inject_response_trace_headers,
    _peer_ip,
    _resolve_route,
)
from conclave_telemetry.paths import normalize_path
from conclave_telemetry.spans import record_scrubbed_exception
from conclave_telemetry.trace_headers import (
    current_trace_headers,
    current_trace_id,
    extract_trace_context,
    traceparent_for_span,
)

http_log = logging.getLogger("conclave.http")


def _start_request_trace(parent_ctx, long_lived):
    token = otel_context.attach(parent_ctx)
    tid = current_trace_id()
    tp = current_trace_headers().get("traceparent")
    if long_lived:
        otel_context.detach(token)
        token = otel_context.attach(otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, True, Context()))
    elif tid is None:
        otel_context.detach(token)
        token = otel_context.attach(otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, True, Context()))
    return token, tid, tp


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

    def _log_quiet_request(
        self,
        scope: dict[str, Any],
        dur_ms,
        method,
        path,
        exc_raised: Exception | None,
        cancelled,
        long_lived,
        effective_status,
    ) -> None:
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

    def _log_request(
        self,
        scope: dict[str, Any],
        dur_ms,
        method,
        path,
        exc_raised: Exception | None,
        cancelled,
        effective_status,
        route,
    ) -> None:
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

    async def _handle_http(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = _headers_dict(scope)
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        caller = headers.get("x-conclave-service")
        parent_ctx = extract_trace_context(headers)
        skip_span = _should_skip_span(path, self.excluded_span_paths)
        t0 = time.perf_counter()
        if skip_span:
            await self._handle_quietly(scope, receive, send, method, path, caller, parent_ctx, t0)
        else:
            await self._handle_in_span(scope, receive, send, method, path, caller, parent_ctx, t0)

    async def _handle_quietly(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        method: str,
        path: str,
        caller: str | None,
        parent_ctx,
        t0: float,
    ) -> None:
        status_code: int | None = None
        exc_raised: Exception | None = None
        cancelled = False

        long_lived = _is_long_lived_stream(path)
        token, tid, tp = _start_request_trace(parent_ctx, long_lived)

        async def _send_passthrough(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
                message = {
                    **message,
                    "headers": _inject_response_trace_headers(list(message.get("headers") or ()), tid, tp),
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
            self._log_quiet_request(
                scope, dur_ms, method, path, exc_raised, cancelled, long_lived, effective_status
            )
            otel_context.detach(token)

    async def _handle_in_span(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        method: str,
        path: str,
        caller: str | None,
        parent_ctx,
        t0: float,
    ) -> None:
        status_code: int | None = None
        exc_raised: Exception | None = None
        cancelled = False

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
                    self._log_request(
                        scope, dur_ms, method, path, exc_raised, cancelled, effective_status, route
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
