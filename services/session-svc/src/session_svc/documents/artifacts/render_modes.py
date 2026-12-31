from __future__ import annotations

from conclave_service import require_caller_roles

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


MAX_INLINE_ARTIFACT_BYTES = 200_000


MAX_CHART_DATA_ROWS = 200


MAX_CHART_SERIES = 8


MAX_AGENT_COMMENTS = 25


VALID_INTERACTIVE_MODES = frozenset({"chart", "html", "svg", "mermaid", "markdown"})


VALID_CHART_TYPES = frozenset(
    {"bar", "grouped_bar", "stacked_bar", "line", "area", "waterfall", "scatter", "donut"}
)


def infer_render_mode(kind: str, name: str) -> str:
    k = (kind or "").strip().lower()
    if k in VALID_INTERACTIVE_MODES:
        return k
    if k == "diagram":
        return "diagram"
    if (name or "").strip().lower().endswith(".chart.json"):
        return "chart"
    if k in ("docx", "xlsx", "pptx", "pdf", "image", "csv", "json", "text"):
        return k
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in (name or "") else ""
    if ext in (".docx", ".doc", ".odt"):
        return "docx"
    if ext in (".xlsx", ".xlsm", ".xlsb", ".xls"):
        return "xlsx"
    if ext in (".pptx", ".ppt", ".odp"):
        return "pptx"
    if ext == ".pdf":
        return "pdf"
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        return "image"
    if ext == ".svg":
        return "svg"
    if ext in (".html", ".htm"):
        return "html"
    if ext in (".mmd", ".mermaid"):
        return "mermaid"
    if ext in (".md", ".markdown") or k == "markdown":
        return "markdown"
    if ext == ".csv":
        return "csv"
    if ext == ".json":
        return "json"
    if ext == ".txt":
        return "text"
    return "file"


def effective_render_mode(stored_mode: str | None, kind: str, name: str) -> str:
    """Resolve effective viewer mode, upgrading legacy '' or 'file' rows via kind/name inference (H7/M12)."""
    sm = (stored_mode or "").strip().lower()
    if sm and sm != "file":
        return sm
    return infer_render_mode(kind, name)


def infer_mime_type(render_mode: str, name: str) -> str:
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in (name or "") else ""
    by_ext = {
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ".pdf": "application/pdf",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".svg": "image/svg+xml",
        ".html": "text/html; charset=utf-8",
        ".md": "text/markdown; charset=utf-8",
        ".csv": "text/csv; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
    }
    if ext in by_ext:
        return by_ext[ext]
    by_mode = {
        "chart": "application/vnd.conclave.chart+json",
        "diagram": "application/vnd.conclave.diagram+json",
        "html": "text/html; charset=utf-8",
        "svg": "image/svg+xml",
        "mermaid": "text/vnd.mermaid",
        "markdown": "text/markdown; charset=utf-8",
        "docx": by_ext[".docx"],
        "xlsx": by_ext[".xlsx"],
        "pptx": by_ext[".pptx"],
        "pdf": by_ext[".pdf"],
        "image": "image/png",
        "csv": by_ext[".csv"],
        "json": by_ext[".json"],
        "text": by_ext[".txt"],
    }
    return by_mode.get(render_mode, "application/octet-stream")
