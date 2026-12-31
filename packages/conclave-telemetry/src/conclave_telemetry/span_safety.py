from __future__ import annotations

import re
from typing import Any

from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.trace import Status, StatusCode

from conclave_telemetry.paths import normalize_path, sanitize_url
from conclave_telemetry.scrubbing import scrub_text, scrub_value

_SQL_VERB_RE = re.compile(r"^\s*(?:/\*.*?\*/\s*)*([A-Za-z]+)", re.DOTALL)


_URL_ATTR_KEYS = frozenset({"http.url", "url.full"})


_PATH_ATTR_KEYS = frozenset({"url.path", "http.target"})


_ALLOWED_GEN_AI_KEYS = frozenset({"gen_ai.tool.name"})


_DROP_SPAN_ATTR_KEYS = frozenset(
    {"url.query", "db.statement", "db.query.text", "http.request.body", "http.response.body"}
)


_DROP_EVENT_ATTR_KEYS = frozenset({"exception.message", "exception.stacktrace"})


_SAFE_STATUS_DESC_RE = re.compile(r"^(?:HTTP \d{3}|[A-Za-z_][A-Za-z0-9_.]*)$")


_EXC_TYPE_PREFIX_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_.]*Error|[A-Za-z_][A-Za-z0-9_.]*Exception|[A-Za-z_][A-Za-z0-9_.]*Violation|[A-Za-z_][A-Za-z0-9_.]*Failure)\s*:"
)


def _sql_operation_verb(stmt: str) -> str:
    m = _SQL_VERB_RE.match(stmt or "")
    if not m:
        return "SQL"
    verb = m.group(1).upper()
    if verb in (
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "WITH",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
        "SET",
        "CREATE",
        "ALTER",
        "DROP",
    ):
        return verb
    return "SQL"


def _sanitize_status_description(desc: str) -> str:
    """Allow only safe fixed status strings (exception type name or ``HTTP 5xx``) on exported spans."""
    s = desc.strip()
    if not s:
        return ""
    if _SAFE_STATUS_DESC_RE.fullmatch(s):
        return s
    m = _EXC_TYPE_PREFIX_RE.match(s)
    if m:
        return m.group(1)
    return "Error"


def sanitize_readable_span(span: ReadableSpan) -> ReadableSpan:
    """Return a sanitized ``ReadableSpan`` safe for export to Tempo, X-Ray, or any OTel collector."""
    raw_attrs = span.attributes or {}
    clean_attrs: dict[str, Any] = {}
    inferred_db_op: str | None = None

    for k, v in raw_attrs.items():
        if k in ("db.statement", "db.query.text"):
            if isinstance(v, str) and not inferred_db_op:
                inferred_db_op = _sql_operation_verb(v)
            continue
        if k in _DROP_SPAN_ATTR_KEYS or (k.startswith("gen_ai.") and k not in _ALLOWED_GEN_AI_KEYS):
            continue
        if k in _URL_ATTR_KEYS and isinstance(v, str):
            clean_attrs[k] = sanitize_url(v)
            continue
        if k in _PATH_ATTR_KEYS and isinstance(v, str):
            clean_attrs[k] = normalize_path(v)
            continue
        cleaned = scrub_value(v, k)
        if isinstance(cleaned, (bool, int, float, str)):
            clean_attrs[k] = cleaned
        elif isinstance(cleaned, (list, tuple)) and all(
            isinstance(x, (bool, int, float, str)) for x in cleaned
        ):
            clean_attrs[k] = tuple(cleaned)

    if inferred_db_op and "db.operation" not in clean_attrs and "db.operation.name" not in clean_attrs:
        clean_attrs["db.operation"] = inferred_db_op

    clean_events: list[Event] = []
    for ev in span.events or ():
        ev_attrs: dict[str, Any] = {}
        for ek, ev_val in (ev.attributes or {}).items():
            if ek in _DROP_EVENT_ATTR_KEYS or (ek.startswith("gen_ai.") and ek not in _ALLOWED_GEN_AI_KEYS):
                continue
            cleaned = scrub_value(ev_val, ek)
            if isinstance(cleaned, (bool, int, float, str)):
                ev_attrs[ek] = cleaned[:500] if isinstance(cleaned, str) else cleaned
        clean_events.append(Event(name=ev.name, attributes=ev_attrs, timestamp=ev.timestamp))

    status = span.status
    if status and status.status_code == StatusCode.ERROR:
        safe_desc = _sanitize_status_description(status.description or "")
        if safe_desc != status.description:
            status = Status(status_code=status.status_code, description=safe_desc)
    elif status and status.description:
        clean_desc = scrub_text(status.description)[:250]
        if clean_desc != status.description:
            status = Status(status_code=status.status_code, description=clean_desc)

    return ReadableSpan(
        name=scrub_text(span.name),
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=clean_attrs,
        events=tuple(clean_events),
        links=span.links,
        kind=span.kind,
        status=status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )
