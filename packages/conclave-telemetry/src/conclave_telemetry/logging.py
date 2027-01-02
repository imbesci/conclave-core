from __future__ import annotations

import datetime
import logging
import traceback
from typing import Any

from opentelemetry import trace

from conclave_telemetry.log_context import _LOG_CONTEXT
from conclave_telemetry.scrubbing import safe_error_summary, scrub_text, scrub_value

_SERVICE_NAME: str = "conclave"
_FACTORY_INSTALLED: bool = False
_PREV_RECORD_FACTORY = logging.getLogRecordFactory()


def _set_default_service_name(service_name: str) -> None:
    global _SERVICE_NAME
    _SERVICE_NAME = service_name


_STD_LOG_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
        "color_message",
    }
)


def _active_trace_fields() -> dict[str, str]:
    span = trace.get_current_span()
    if span is None:
        return {}
    sc = span.get_span_context()
    if not sc or not sc.is_valid:
        return {}
    tid = f"{sc.trace_id:032x}"
    return {
        "trace_id": tid,
        "span_id": f"{sc.span_id:016x}",
        "trace_flags": f"{int(sc.trace_flags):02x}",
        "xray_trace_id": f"1-{tid[:8]}-{tid[8:]}",
    }


def _build_record_dict(record: logging.LogRecord, default_service: str) -> dict[str, Any]:
    ts = (
        datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        + "Z"
    )
    ctx = getattr(record, "_conclave_ctx", None)
    if ctx is None:
        ctx = _LOG_CONTEXT.get() or {}
    trace_fields = getattr(record, "_conclave_trace", None)
    if trace_fields is None:
        trace_fields = _active_trace_fields()
    service = ctx.get("service") or default_service or _SERVICE_NAME

    payload: dict[str, Any] = {
        "ts": ts,
        "level": record.levelname,
        "service": service,
        "logger": record.name,
    }

    event_name = getattr(record, "event", None)
    if event_name:
        payload["event"] = str(event_name)

    payload["msg"] = scrub_text(record.getMessage())
    payload.update(trace_fields)

    for k, v in ctx.items():
        if k != "service" and k not in payload and v is not None:
            payload[k] = v

    for k, v in record.__dict__.items():
        if k in _STD_LOG_RECORD_ATTRS or k.startswith("_") or k == "event":
            continue
        if v is None:
            continue
        if k == "http" and isinstance(v, dict):
            payload["http"] = scrub_value(v)
        elif k == "fields" and isinstance(v, dict):
            for fk, fv in v.items():
                if fv is not None and fk not in payload:
                    payload[fk] = scrub_value(fv, str(fk))
        elif k not in payload:
            payload[k] = scrub_value(v, k)

    if record.exc_info and record.exc_info[0] is not None:
        exc_type, exc_val, exc_tb = record.exc_info
        frames = "".join(traceback.format_tb(exc_tb)) if exc_tb is not None else ""
        payload["error"] = {
            "type": exc_type.__name__,
            "message": safe_error_summary(exc_val)[:500] if exc_val is not None else exc_type.__name__,
            **({"stack": scrub_text(frames[-4000:])} if frames else {}),
        }

    return payload


def _install_record_factory() -> None:
    global _FACTORY_INSTALLED
    if _FACTORY_INSTALLED:
        return
    prev = _PREV_RECORD_FACTORY

    def _factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = prev(*args, **kwargs)
        record._conclave_ctx = dict(_LOG_CONTEXT.get() or {})
        record._conclave_trace = _active_trace_fields()
        return record

    logging.setLogRecordFactory(_factory)
    _FACTORY_INSTALLED = True


def log_event(
    logger: logging.Logger,
    level: int,
    event: str,
    msg: str,
    *,
    exc_info: Any = None,
    **fields: Any,
) -> None:
    """Emit a structured log event with explicit event name and safe metadata fields."""
    logger.log(level, msg, exc_info=exc_info, extra={"event": event, "fields": fields})
