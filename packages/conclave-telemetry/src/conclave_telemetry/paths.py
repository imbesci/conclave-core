from __future__ import annotations

from urllib.parse import urlsplit

from conclave_telemetry.safe_keys import (
    _HEX_OR_OPAQUE_ID_RE,
    _NUMERIC_SEG_RE,
    _PREFIXED_ID_SEG_RE,
    _UUID_SEG_RE,
    _WEBHOOK_PATH_RE,
)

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
            or (
                prev_seg in _COLLECTION_SEGMENTS
                and seg.lower() not in _STATIC_SUBACTIONS
                and not seg.startswith("{")
            )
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
