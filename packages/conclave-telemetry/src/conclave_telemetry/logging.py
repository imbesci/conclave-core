"""Structured JSON (and optional pretty TTY) logging with automatic W3C trace correlation and secret scrubbing.

Every log record emitted through Python's standard ``logging`` module automatically receives:
- ``ts``: UTC ISO-8601 timestamp with millisecond precision
- ``level``: uppercase log level
- ``service``: active service name
- ``logger``: logger name
- ``trace_id`` / ``span_id`` / ``trace_flags`` / ``xray_trace_id``: live W3C Trace Context from the active span
- bound domain context (``task_id``, ``root_task_id``, ``space_id``, ``session_id``, ``sandbox_id``, ``workflow_id``, etc.)
- structured ``http`` / ``error`` objects when present

Sensitive tokens, keys, credentials, webhook URLs, URL query strings, Postgres failing-row DETAIL lines,
and content-bearing fields are scrubbed automatically before emission.
"""

from __future__ import annotations

import contextvars
import datetime
import json
import logging
import os
import re
import sys
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

from opentelemetry import trace

# Safe metadata-only domain fields allowed on both structured logs and OTel spans.
SAFE_DOMAIN_KEYS: frozenset[str] = frozenset(
    {
        "service",
        "caller_service",
        "principal_id",
        "task_id",
        "root_task_id",
        "parent_task_id",
        "space_id",
        "epoch",
        "session_id",
        "sandbox_id",
        "workflow_id",
        "launch_id",
        "approval_id",
        "outbox_id",
        "delivery_id",
        "question_id",
        "review_id",
        "artifact_id",
        "run_id",
        "playbook_id",
        "request_id",
        "export_id",
        "jti",
        "tool",
        "role",
        "agent",
        "decision",
        "reason",
        "job",
        "kind",
        "source_id",
        "event_id",
        "bus_event_id",
        "causation_id",
        "batch_seq",
    }
)

# Safe telemetry / usage metric keys that contain words like "token", "body", or "message"
# (e.g., input_tokens, token_budget, body_bytes, message_count) and must NOT be redacted.
SAFE_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "tokens",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "prompt_tokens",
        "completion_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "max_tokens",
        "token_budget",
        "token_count",
        "body_bytes",
        "message_count",
    }
)
_SAFE_METRIC_SUFFIXES = ("_tokens", "_count", "_bytes", "_budget", "_ms")

SENSITIVE_KEY_RE = re.compile(
    r"(authorization|cookie|api_key|apikey|secret|password|passwd|private_key|ciphertext|nonce|"
    r"signing_secret|broker_key|codec_key|access_token|refresh_token|id_token|auth_token|bearer|"
    r"token|prompt|completion|messages|arguments|body)",
    re.IGNORECASE,
)

# Match DSN passwords including empty-username DSNs like redis://:pw@host
_DSN_PASSWORD_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s/@]*:)[^@\s/]+(@)")
_WEBHOOK_PATH_RE = re.compile(r"(/(?:webhookb2|webhooks|IncomingWebhook|hooks))/[^\s\"'?#]+", re.IGNORECASE)
_URL_QUERY_IN_TEXT_RE = re.compile(r"(https?://[^\s\"'<>)}\]?#]+)\?[^\s\"'<>)}\]#]+")
_PG_DETAIL_LINE_RE = re.compile(r"(?im)((?:^|\\n)\s*(?:DETAIL|CONTEXT):\s*)[^\n\\]*")
_PG_KEY_DETAIL_RE = re.compile(r"(?i)(Key\s*)\([^)]*\)=\([^)]*\)")
_PG_FAILING_ROW_RE = re.compile(r"(?i)(Failing row contains\s*)\([^)]*\)")
_PYDANTIC_INPUT_RE = re.compile(r"(input_value=).*?(?=,\s*input_type=|\])", re.DOTALL)
_QUERY_SECRET_RE = re.compile(
    r"((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|x-api-key|"
    r"sig|signature|password|passwd|secret|token)=)[^&\s\"']+",
    re.IGNORECASE,
)

SECRET_VALUE_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-]{12,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|"
    r"(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}|"
    r"sk-or-v1-[A-Za-z0-9]{10,}|"
    r"sk-[A-Za-z0-9_\-]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|"
    r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----)"
)

_UUID_SEG_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Generic Conclave prefixed ID (e.g., t_..., sp_..., ps_..., wc_..., fs_..., lnc_..., apr_...)
_PREFIXED_ID_SEG_RE = re.compile(r"^[a-z]{1,6}_[A-Za-z0-9_\-]{6,}$")
_NUMERIC_SEG_RE = re.compile(r"^\d+$")
_HEX_OR_OPAQUE_ID_RE = re.compile(r"^[A-Fa-f0-9]{16,}$|^[A-Za-z0-9_\-]{24,}$")

_COLLECTION_SEGMENTS: frozenset[str] = frozenset(
    {
        "spaces",
        "tasks",
        "runs",
        "approvals",
        "questions",
        "artifacts",
        "messages",
        "principals",
        "workflows",
        "playbooks",
        "schedules",
        "diagrams",
        "grids",
        "monitors",
        "reviews",
        "scenarios",
        "files",
        "channels",
        "sources",
        "exports",
        "deliveries",
        "sessions",
        "sandboxes",
        "users",
        "notes",
        "launches",
        "connectors",
        "divisions",
        "items",
        "members",
        "documents",
        "packs",
        "checks",
        "entries",
        "groups",
        "ingest",
    }
)
_STATIC_SUBACTIONS: frozenset[str] = frozenset(
    {
        "search",
        "list",
        "create",
        "new",
        "activity",
        "claim",
        "sync",
        "export",
        "verify",
        "events",
        "config",
        "status",
        "healthz",
        "readyz",
        "live",
        "live-stream",
        "stream",
        "outbox",
        "inbox",
        "settings",
        "summary",
        "batch",
        "upload",
        "download",
        "preview",
        "all",
        "me",
        "mine",
        "default",
        "active",
        "open",
        "closed",
        "pending",
        "stats",
        "metrics",
        "catalog",
        "manifest",
        "models",
        "modes",
        "count",
        "templates",
        "template",
        "check-invite",
        "known",
        "page",
        "at-work",
        "check-tool-approval",
        "lost",
        "stopped",
        "read",
        "run",
        "from-source",
        "zip",
        "archive",
        "unarchive",
        "invite",
        "invites",
        "members",
        "permissions",
        "roles",
        "history",
        "drafts",
        "publish",
        "cancel",
        "steer",
        "decide",
        "decided",
        "answer",
        "answered",
        "trigger",
        "applied",
        "sections",
        "failed",
        "started",
        "done",
        "delivery",
        "evictions",
        "latest",
        "current",
        "schema",
        "my-connections",
    }
)

_LOG_CONTEXT: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "conclave_log_context", default=None
)
_SERVICE_NAME: str = "conclave"
_FACTORY_INSTALLED: bool = False
_PREV_RECORD_FACTORY = logging.getLogRecordFactory()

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


def format_xray_trace_id(trace_id: str | None) -> str | None:
    """Format a 32-hex W3C trace ID as an AWS X-Ray trace ID (``1-<8-hex>-<24-hex>``)."""
    if not trace_id or len(trace_id) != 32:
        return None
    return f"1-{trace_id[:8]}-{trace_id[8:]}"


def normalize_path(path: str) -> str:
    """Normalize dynamic IDs and redact webhook secret paths for low-cardinality span names & URLs."""
    if not path:
        return "/"
    clean = path.split("?", 1)[0].split("#", 1)[0]
    if _WEBHOOK_PATH_RE.search(clean):
        return _WEBHOOK_PATH_RE.sub(r"\1/[REDACTED]", clean)
    parts = clean.split("/")
    out: list[str] = []
    prev_seg = ""
    for seg in parts:
        if not seg:
            out.append(seg)
            continue
        is_id = (
            bool(_UUID_SEG_RE.match(seg))
            or bool(_PREFIXED_ID_SEG_RE.match(seg))
            or bool(_NUMERIC_SEG_RE.match(seg))
            or bool(_HEX_OR_OPAQUE_ID_RE.match(seg))
            or seg.startswith("p:")
            or (prev_seg in _COLLECTION_SEGMENTS and seg.lower() not in _STATIC_SUBACTIONS and not seg.startswith("{"))
        )
        out.append(":id" if is_id else seg)
        prev_seg = ":id" if is_id else seg.lower()
    return "/".join(out) or "/"


def sanitize_url(url: str) -> str:
    """Reduce a URL to ``scheme://host[:port]/normalized-path`` with query, fragment, creds & webhook secrets stripped."""
    if not url:
        return ""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "[INVALID_URL]"
    host = parsed.hostname or ""
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    clean_path = normalize_path(parsed.path or "/")
    if parsed.scheme and netloc:
        return f"{parsed.scheme}://{netloc}{clean_path}"
    return clean_path


def _is_safe_key(key_hint: str) -> bool:
    lk = key_hint.lower()
    if lk in SAFE_DOMAIN_KEYS or lk in SAFE_METRIC_KEYS:
        return True
    tail = lk.rsplit(".", 1)[-1]
    if tail in SAFE_DOMAIN_KEYS or tail in SAFE_METRIC_KEYS:
        return True
    return tail.endswith(_SAFE_METRIC_SUFFIXES)


def scrub_text(text: str) -> str:
    if len(text) < 4:
        return text
    out = text
    has_scheme = "://" in out
    if has_scheme and "@" in out:
        out = _DSN_PASSWORD_RE.sub(r"\1[REDACTED]\2", out)
    if "/" in out:
        out = _WEBHOOK_PATH_RE.sub(r"\1/[REDACTED]", out)
    if has_scheme and "?" in out:
        out = _URL_QUERY_IN_TEXT_RE.sub(r"\1?[REDACTED]", out)
    if ":" in out:
        out = _PG_DETAIL_LINE_RE.sub(r"\1[REDACTED]", out)
    if "(" in out:
        if "=" in out:
            out = _PG_KEY_DETAIL_RE.sub(r"\1([REDACTED])=([REDACTED])", out)
        out = _PG_FAILING_ROW_RE.sub(r"\1([REDACTED])", out)
    if "=" in out:
        if "input_value=" in out:
            out = _PYDANTIC_INPUT_RE.sub(r"\1[REDACTED]", out)
        out = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    if len(out) >= 15:
        out = SECRET_VALUE_RE.sub("[REDACTED]", out)
    return out


def safe_error_summary(exc: BaseException) -> str:
    """Build a content-safe error summary for logs (never exposing Postgres failing rows, URL queries, or input values)."""
    # psycopg.Error: keep sqlstate + primary message only (never DETAIL / CONTEXT / failing row values)
    sqlstate = getattr(exc, "sqlstate", None)
    diag = getattr(exc, "diag", None)
    if sqlstate is not None or diag is not None:
        primary = getattr(diag, "message_primary", None) if diag is not None else None
        parts = [f"sqlstate={sqlstate}"] if sqlstate else []
        if isinstance(primary, str) and primary:
            parts.append(scrub_text(primary))
        return " ".join(parts) or type(exc).__name__

    # pydantic / FastAPI validation errors: summarize count and field paths only (never raw input_value / body)
    if type(exc).__name__ in ("ValidationError", "RequestValidationError", "ResponseValidationError") and callable(
        getattr(exc, "errors", None)
    ):
        try:
            errs = exc.errors()  # type: ignore[attr-defined]
            locs = [".".join(str(p) for p in (e.get("loc") or ())) for e in errs[:5] if isinstance(e, dict)]
            loc_str = f" at {', '.join(loc for loc in locs if loc)}" if any(locs) else ""
            return f"{type(exc).__name__} ({len(errs)} error(s){loc_str})"
        except Exception:  # noqa: BLE001
            return type(exc).__name__

    # httpx.HTTPStatusError / RequestError: guard .request/.response (raises RuntimeError if unset on hand-built errors)
    try:
        resp = getattr(exc, "response", None)
    except RuntimeError:
        resp = None
    try:
        req = getattr(exc, "request", None)
    except RuntimeError:
        req = None
    if resp is not None and hasattr(resp, "status_code"):
        url_str = sanitize_url(str(getattr(req, "url", "") or "")) if req is not None else ""
        return f"HTTP {resp.status_code}" + (f" on {url_str}" if url_str else "")
    if req is not None and hasattr(req, "url"):
        return f"{type(exc).__name__} on {sanitize_url(str(req.url))}"

    return scrub_text(str(exc))


def scrub_value(value: Any, key_hint: str = "") -> Any:
    if key_hint and not _is_safe_key(key_hint) and SENSITIVE_KEY_RE.search(key_hint):
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {str(k): scrub_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_value(v) for v in value]
    return scrub_text(str(value))


def get_log_context() -> dict[str, Any]:
    return dict(_LOG_CONTEXT.get() or {})


def bind_log_context(**fields: Any) -> dict[str, Any]:
    """Bind safe domain metadata into the current contextvar and active OpenTelemetry span."""
    current = dict(_LOG_CONTEXT.get() or {})
    span = trace.get_current_span()
    span_recording = span is not None and span.is_recording()
    for k, v in fields.items():
        if v is None or k not in SAFE_DOMAIN_KEYS:
            continue
        clean = scrub_value(v, k)
        current[k] = clean
        if span_recording and k != "service":
            if isinstance(clean, (bool, int, float, str)):
                span.set_attribute(f"conclave.{k}", clean)
            else:
                span.set_attribute(f"conclave.{k}", str(clean))
    _LOG_CONTEXT.set(current)
    return current


@contextmanager
def domain_context(**fields: Any) -> Iterator[dict[str, Any]]:
    """Temporarily bind domain metadata onto both structured logs and the active OTel span."""
    prev = _LOG_CONTEXT.get()
    token = _LOG_CONTEXT.set(dict(prev or {}))
    try:
        yield bind_log_context(**fields)
    finally:
        _LOG_CONTEXT.reset(token)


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
    ts = datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC).strftime(
        "%Y-%m-%dT%H:%M:%S.%f"
    )[:-3] + "Z"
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
        # Format ONLY stack frames (drop the trailing raw exception message line from format_exception).
        frames = "".join(traceback.format_tb(exc_tb)) if exc_tb is not None else ""
        payload["error"] = {
            "type": exc_type.__name__,
            "message": safe_error_summary(exc_val)[:500] if exc_val is not None else exc_type.__name__,
            **({"stack": scrub_text(frames[-4000:])} if frames else {}),
        }

    return payload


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
        return f"\033[90m{t}\033[0m {lvl} \033[34m[{svc}]\033[0m\033[90m{tr}{sp}\033[0m{ev} {d['msg']}{extras}"


def _install_record_factory() -> None:
    global _FACTORY_INSTALLED
    if _FACTORY_INSTALLED:
        return
    prev = _PREV_RECORD_FACTORY

    def _factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = prev(*args, **kwargs)
        record._conclave_ctx = dict(_LOG_CONTEXT.get() or {})  # type: ignore[attr-defined]
        record._conclave_trace = _active_trace_fields()  # type: ignore[attr-defined]
        return record

    logging.setLogRecordFactory(_factory)
    _FACTORY_INSTALLED = True


def configure_logging(service_name: str, *, level: str | None = None) -> None:
    """Install Conclave's unified structured logger on the root logger (and uvicorn loggers)."""
    global _SERVICE_NAME
    _SERVICE_NAME = service_name
    _install_record_factory()

    lvl_name = (level or os.environ.get("LOG_LEVEL") or "INFO").upper()
    lvl = getattr(logging, lvl_name, logging.INFO)

    fmt_mode = os.environ.get("CONCLAVE_LOG_FORMAT", "").strip().lower()
    if not fmt_mode:
        fmt_mode = "pretty" if sys.stderr.isatty() and os.environ.get("CONCLAVE_PRETTY_LOGS") == "1" else "json"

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
