from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from conclave_telemetry.middleware.middleware import ObservabilityMiddleware
from conclave_telemetry.middleware.quiet_paths import _DEFAULT_EXCLUDED_SPAN_PARTS, _DEFAULT_QUIET_LOG_PATHS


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
