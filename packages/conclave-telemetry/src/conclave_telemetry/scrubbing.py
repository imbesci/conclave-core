from __future__ import annotations

from typing import Any

from conclave_telemetry.paths import sanitize_url
from conclave_telemetry.safe_keys import (
    _DSN_PASSWORD_RE,
    _PG_DETAIL_LINE_RE,
    _PG_FAILING_ROW_RE,
    _PG_KEY_DETAIL_RE,
    _PYDANTIC_INPUT_RE,
    _QUERY_SECRET_RE,
    _SAFE_METRIC_SUFFIXES,
    _URL_QUERY_IN_TEXT_RE,
    _WEBHOOK_PATH_RE,
    SAFE_DOMAIN_KEYS,
    SAFE_METRIC_KEYS,
    SECRET_VALUE_RE,
    SENSITIVE_KEY_RE,
)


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
    sqlstate = getattr(exc, "sqlstate", None)
    diag = getattr(exc, "diag", None)
    if sqlstate is not None or diag is not None:
        primary = getattr(diag, "message_primary", None) if diag is not None else None
        parts = [f"sqlstate={sqlstate}"] if sqlstate else []
        if isinstance(primary, str) and primary:
            parts.append(scrub_text(primary))
        return " ".join(parts) or type(exc).__name__

    if type(exc).__name__ in (
        "ValidationError",
        "RequestValidationError",
        "ResponseValidationError",
    ) and callable(getattr(exc, "errors", None)):
        try:
            errs = exc.errors()
            locs = [".".join(str(p) for p in (e.get("loc") or ())) for e in errs[:5] if isinstance(e, dict)]
            loc_str = f" at {', '.join(loc for loc in locs if loc)}" if any(locs) else ""
            return f"{type(exc).__name__} ({len(errs)} error(s){loc_str})"
        except Exception:
            return type(exc).__name__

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
