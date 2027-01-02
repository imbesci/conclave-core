from __future__ import annotations

import json
import logging
import os
import sys

from conclave_telemetry.logging import (
    _build_record_dict,
    _install_record_factory,
    _set_default_service_name,
)


class ConclaveJsonFormatter(logging.Formatter):
    """Single-line canonical JSON log formatter with W3C trace correlation and scrubbing."""

    def __init__(self, service_name: str) -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        data = _build_record_dict(record, self.service_name)
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)


_LEVEL_COLORS = {
    "DEBUG": "\033[36mDBG\033[0m",
    "INFO": "\033[32mINF\033[0m",
    "WARNING": "\033[33mWRN\033[0m",
    "ERROR": "\033[31mERR\033[0m",
    "CRITICAL": "\033[35mCRT\033[0m",
}


class ConclavePrettyFormatter(logging.Formatter):
    """Compact, colorized single-line formatter for interactive TTY local development."""

    def __init__(self, service_name: str) -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        d = _build_record_dict(record, self.service_name)
        t = d["ts"][11:23]
        lvl = _LEVEL_COLORS.get(d["level"], d["level"][:3])
        svc = d["service"]
        tr = f" tr={d['trace_id'][:12]}" if "trace_id" in d else ""
        sp = f" sp={d['span_id'][:8]}" if "span_id" in d else ""
        ev = f" \033[1m{d['event']}\033[0m" if "event" in d else ""
        kv_parts: list[str] = []
        if isinstance(d.get("http"), dict):
            h = d["http"]
            kv_parts.append(
                f"{h.get('method', '')} {h.get('path', '')} {h.get('status', '')} {h.get('duration_ms', '')}ms".strip()
            )
        for k in (
            "task_id",
            "root_task_id",
            "space_id",
            "session_id",
            "sandbox_id",
            "workflow_id",
            "tool",
            "caller_service",
        ):
            if k in d:
                kv_parts.append(f"{k}={d[k]}")
        if isinstance(d.get("error"), dict):
            kv_parts.append(f"err={d['error']['type']}:{d['error']['message']}")
        extras = ("  " + " ".join(kv_parts)) if kv_parts else ""
        return (
            f"\033[90m{t}\033[0m {lvl} \033[34m[{svc}]\033[0m\033[90m{tr}{sp}\033[0m{ev} {d['msg']}{extras}"
        )


def configure_logging(service_name: str, *, level: str | None = None) -> None:
    """Install Conclave's unified structured logger on the root logger (and uvicorn loggers)."""
    _set_default_service_name(service_name)
    _install_record_factory()

    lvl_name = (level or os.environ.get("LOG_LEVEL") or "INFO").upper()
    lvl = getattr(logging, lvl_name, logging.INFO)

    fmt_mode = os.environ.get("CONCLAVE_LOG_FORMAT", "").strip().lower()
    if not fmt_mode:
        fmt_mode = (
            "pretty" if sys.stderr.isatty() and os.environ.get("CONCLAVE_PRETTY_LOGS") == "1" else "json"
        )

    formatter: logging.Formatter = (
        ConclavePrettyFormatter(service_name) if fmt_mode == "pretty" else ConclaveJsonFormatter(service_name)
    )

    root = logging.getLogger()
    root.setLevel(lvl)

    non_pytest_handlers = [h for h in root.handlers if not h.__class__.__module__.startswith("_pytest")]
    for h in non_pytest_handlers:
        root.removeHandler(h)

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(formatter)
    stream_handler.setLevel(lvl)
    root.addHandler(stream_handler)

    for uv_name in ("uvicorn", "uvicorn.error"):
        uv_log = logging.getLogger(uv_name)
        uv_log.handlers = []
        uv_log.propagate = True
        uv_log.setLevel(lvl)
    uv_access = logging.getLogger("uvicorn.access")
    uv_access.handlers = []
    uv_access.propagate = False
    uv_access.disabled = True

    for noisy in ("httpx", "httpx2", "httpcore", "urllib3.connectionpool"):
        logging.getLogger(noisy).setLevel(max(lvl, logging.WARNING))
