"""Where in a document a comment belongs.

An anchor is a flat map with a ``kind`` that fits the document, a position, and the text that was there (``quote``).
The quote is what lets a comment find its place in the next version, or be shown as belonging to an earlier one.

* ``paragraph``: Word. ``ref`` is ``p12``, or ``t0r1c2p0`` inside a table; ``start``/``end`` mark selected words.
* ``cell``: Excel and CSV. ``sheet`` and ``range`` (``C14`` or ``C14:D20``).
* ``page``: PDF. ``page``, and optionally a region ``x, y, w, h`` as shares of the page.
* ``slide``: PowerPoint. ``slide``, and optionally ``shape``.
* ``chart``: ``series`` and/or ``point``.
* ``text``: Markdown and plain text. ``start``/``end`` in the source when known.
* ``element``: HTML and SVG. ``path`` is the child position at each level, e.g. ``0.2.1``.
* ``file``: the whole document.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from fastapi import HTTPException

MAX_QUOTE_CHARS = 1_000
_CELL_RE = re.compile(r"^\$?([A-Za-z]{1,3})\$?([1-9][0-9]{0,6})(?::\$?([A-Za-z]{1,3})\$?([1-9][0-9]{0,6}))?$")
_PARAGRAPH_RE = re.compile(r"^(?:p\d{1,6}|t\d{1,5}r\d{1,5}c\d{1,4}p\d{1,5})$")
_PATH_RE = re.compile(r"^\d{1,5}(?:\.\d{1,5}){0,63}$")

_KINDS_BY_MODE = {
    "docx": "paragraph",
    "xlsx": "cell",
    "csv": "cell",
    "pdf": "page",
    "pptx": "slide",
    "chart": "chart",
    "markdown": "text",
    "text": "text",
    "json": "text",
    "mermaid": "text",
    "html": "element",
    "svg": "element",
}
TYPED_KINDS = frozenset(_KINDS_BY_MODE.values()) | {"file"}


def _bad(message: str) -> HTTPException:
    return HTTPException(400, f"comment anchor {message}")


def _text(anchor: dict, key: str, limit: int) -> str:
    value = anchor.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise _bad(f"'{key}' must be text")
    if len(value) > limit:
        raise _bad(f"'{key}' must be at most {limit} characters")
    return value.strip()


def _whole(anchor: dict, key: str, low: int, high: int) -> int | None:
    value = anchor.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise _bad(f"'{key}' must be a whole number from {low} to {high}")
    return value


def _span(anchor: dict, out: dict) -> None:
    start, end = _whole(anchor, "start", 0, 5_000_000), _whole(anchor, "end", 0, 5_000_000)
    if start is not None and end is not None and end > start:
        out.update(start=start, end=end)


def normalize_cell_range(value: str) -> str:
    m = _CELL_RE.match(value.strip())
    if not m:
        raise _bad("'range' must be a cell such as C14 or a range such as C14:D20")
    first = f"{m[1].upper()}{m[2]}"
    return (
        first if not m[3] or (m[3].upper(), m[4]) == (m[1].upper(), m[2]) else f"{first}:{m[3].upper()}{m[4]}"
    )


def normalize_anchor(anchor: dict[str, Any], render_mode: str) -> dict[str, Any] | None:
    """Validate a typed anchor against the kind of document it is on, keeping only the fields it may have.

    Returns None for an untyped anchor (``{}`` or the older free-text ``{"ref": "Section 2"}``), which the caller
    checks under the older, tighter limits.
    """
    kind = anchor.get("kind")
    if kind not in TYPED_KINDS:
        return None
    if kind != "file" and _KINDS_BY_MODE.get(render_mode) != kind:
        raise _bad(f"of kind '{kind}' doesn't fit this type of document")
    out: dict[str, Any] = {"kind": kind}
    quote = _text(anchor, "quote", MAX_QUOTE_CHARS)
    if kind == "paragraph":
        ref = _text(anchor, "ref", 40)
        if not _PARAGRAPH_RE.match(ref):
            raise _bad("needs a paragraph reference")
        out["ref"] = ref
        _span(anchor, out)
    elif kind == "cell":
        out["range"] = normalize_cell_range(_text(anchor, "range", 40))
        if sheet := _text(anchor, "sheet", 120):
            out["sheet"] = sheet
        elif render_mode == "xlsx":
            raise _bad("needs the sheet name")
    elif kind == "page":
        page = _whole(anchor, "page", 1, 100_000)
        if page is None:
            raise _bad("needs a page number")
        out["page"] = page
        box = [anchor.get(k) for k in ("x", "y", "w", "h")]
        if any(v is not None for v in box):
            if not all(
                isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 <= v <= 1
                for v in box
            ):
                raise _bad("region must be four numbers from 0 to 1")
            out.update({k: round(float(v), 5) for k, v in zip(("x", "y", "w", "h"), box, strict=True)})
    elif kind == "slide":
        slide = _whole(anchor, "slide", 1, 10_000)
        if slide is None:
            raise _bad("needs a slide number")
        out["slide"] = slide
        if shape := _text(anchor, "shape", 120):
            out["shape"] = shape
    elif kind == "chart":
        series, point = _text(anchor, "series", 80), anchor.get("point")
        if series:
            out["series"] = series
        if point is not None:
            if isinstance(point, bool) or not isinstance(point, (str, int, float)) or len(str(point)) > 120:
                raise _bad("'point' must be a short label")
            if isinstance(point, float) and not math.isfinite(point):
                raise _bad("'point' must be a short label")
            out["point"] = point.strip() if isinstance(point, str) else point
        if not series and "point" not in out:
            raise _bad("needs a series or a point")
        quote = quote or ", ".join(
            str(v) for v in (out.get("series"), out.get("point")) if v not in (None, "")
        )
    elif kind == "text":
        if not quote:
            raise _bad("needs the selected text")
        _span(anchor, out)
    elif kind == "element":
        path = _text(anchor, "path", 400)
        if not _PATH_RE.match(path):
            raise _bad("needs an element position")
        out["path"] = path
    if quote:
        out["quote"] = quote
    return out


def anchor_label(anchor: dict[str, Any] | None) -> str:
    """A place in words, for prompts, change lists and Word comments. Never an internal reference."""
    a = anchor or {}
    kind = a.get("kind")
    if kind == "cell":
        return f"{a['sheet']}!{a['range']}" if a.get("sheet") else str(a.get("range") or "")
    if kind == "page" or (kind not in TYPED_KINDS and a.get("page")):
        return f"Page {a['page']}"
    if kind == "slide":
        return f"Slide {a['slide']}"
    if kind == "chart":
        return ", ".join(str(v) for v in (a.get("series"), a.get("point")) if v not in (None, ""))
    if kind == "paragraph":
        return "Paragraph"
    if kind in (None, "") and a.get("ref"):
        return str(a["ref"])
    return ""


def squash(text: str) -> str:
    """Text for comparing across versions: spacing and quote styles vary, words and figures don't."""
    text = text.translate({0x2018: "'", 0x2019: "'", 0x201C: '"', 0x201D: '"', 0x00A0: " ", 0x2011: "-"})
    return " ".join(text.split())


def anchor_json(anchor: dict[str, Any]) -> str:
    return json.dumps(anchor, separators=(",", ":"), allow_nan=False, ensure_ascii=False)
