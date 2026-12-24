"""Exact edits to documents kept as text: Markdown, HTML, SVG, diagrams and charts.

An agent proposes edits as ``{ref, old, new}``; this code makes them. An edit is refused, never guessed, when its old
text isn't there any more, appears more than once, or overlaps another edit. Office files are edited the same way in the
edge, which has the bytes.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

_QUOTES = {"'": "['\u2018\u2019]", '"': '["\u201c\u201d]', "-": "[-\u2010\u2011\u2013]"}
_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_VALID_ACTIONS = frozenset({"replace", "insert_after"})

GONE = "The text to change is no longer there."
AMBIGUOUS = "The text to change appears more than once, so it isn't clear which one was meant."
OVERLAP = "This overlaps with another change to the same text."
BAD_ACTION = "This kind of edit isn't supported."
BAD_EDIT = "This edit couldn't be read."


def _edit_str(edit: dict[str, Any], key: str) -> str:
    value = edit.get(key)
    return "" if value is None else str(value)


def find_spans(haystack: str, needle: str, start: int = 0, end: int | None = None) -> list[tuple[int, int]]:
    """Where ``needle`` occurs, allowing only for different spacing and quote styles."""
    words = needle.split()
    if not words:
        return []
    exact, at = [], haystack.find(needle, start, end)
    while at != -1 and len(exact) < 3:
        exact.append((at, at + len(needle)))
        at = haystack.find(needle, at + 1, end)
    if exact:
        return exact
    pattern = r"\s+".join("".join(_QUOTES.get(ch, re.escape(ch)) for ch in w) for w in words)
    found = []
    for m in re.compile(pattern).finditer(haystack, start, len(haystack) if end is None else end):
        found.append(m.span())
        if len(found) == 3:
            break
    return found


def text_blocks(content: str, *, paragraphs: bool) -> list[dict[str, Any]]:
    """``content`` in pieces a person would point at, each with its first line as ``ref`` and its place in the text."""
    blocks: list[dict[str, Any]] = []
    pos, start, first, fenced = 0, None, 0, False

    def close(end: int) -> None:
        nonlocal start
        if start is not None and content[start:end].strip():
            text = content[start:end].rstrip("\n")
            blocks.append({"ref": f"L{first}", "text": text, "start": start, "end": start + len(text)})
        start = None

    for number, line in enumerate(content.splitlines(keepends=True), start=1):
        blank = not line.strip()
        if paragraphs and _FENCE_RE.match(line):
            fenced = not fenced
        if not paragraphs or (blank and not fenced):
            close(pos)
        if start is None and not blank:
            start, first = pos, number
        pos += len(line)
    close(pos)
    return blocks


def apply_text_edits(content: str, edits: list[dict[str, Any]], *, paragraphs: bool) -> tuple[str, list[dict[str, Any]]]:
    """``(new content, one outcome per edit)``. An outcome is ``{status: applied | refused, reason, place, before, after}``."""
    by_ref = {b["ref"]: b for b in text_blocks(content, paragraphs=paragraphs)}
    taken: list[tuple[int, int, str]] = []
    outcomes: list[dict[str, Any]] = []
    for e in edits:
        if not isinstance(e, dict):
            outcomes.append({"status": "refused", "reason": BAD_EDIT, "place": "", "before": "", "after": ""})
            continue
        old, new, action = _edit_str(e, "old"), _edit_str(e, "new"), e.get("action")
        block = by_ref.get(_edit_str(e, "ref"))
        out = {"status": "refused", "reason": GONE, "place": f"Line {block['ref'][1:]}" if block else "", "before": old, "after": new}
        outcomes.append(out)
        if action is not None and action not in _VALID_ACTIONS:
            out["reason"] = BAD_ACTION
            continue
        insert = action == "insert_after"
        spans = find_spans(content, old, block["start"], block["end"]) if block else []
        spans = spans or find_spans(content, old)
        if len(spans) != 1:
            out["reason"] = AMBIGUOUS if spans else GONE
            continue
        start, end = spans[0]
        if insert:
            home = next((b for b in by_ref.values() if b["start"] <= start and end <= b["end"]), None)
            start = end = home["end"] if home else end
            new = ("\n\n" if paragraphs else "\n") + new.strip("\n")
            out["before"] = ""
        if any(start < t_end and t_start < end or (start == end and t_start < start < t_end) for t_start, t_end, _ in taken):
            out["reason"] = OVERLAP
            continue
        if not insert and content[start:end] == new:
            out["reason"] = "The text already says this."
            continue
        taken.append((start, end, new))
        out.update(status="applied", reason="", place=f"Line {content.count(chr(10), 0, start) + 1}")
    for start, end, new in sorted(taken, key=lambda t: (t[0], t[1]), reverse=True):
        content = content[:start] + new + content[end:]
    return content, outcomes


# ---------------------------------------------------------------- charts
_CHART_FIELDS = {
    "title": "Title", "subtitle": "Subtitle", "type": "Chart type", "yLabel": "Axis label", "valuePrefix": "Text before values",
    "valueSuffix": "Text after values", "notes": "Notes",
}


def _shown(value: Any) -> str:
    if isinstance(value, float) and math.isfinite(value) and abs(value) < 1e15 and value.is_integer():
        return str(int(value))
    return "" if value is None else str(value)


def chart_blocks(content: str) -> list[dict[str, Any]]:
    """Every value in a chart that can be changed, one per entry."""
    spec = json.loads(content)
    out = [{"ref": k, "place": name, "text": _shown(spec.get(k))} for k, name in _CHART_FIELDS.items()]
    for s in spec["series"]:
        out.append({"ref": f"series:{s['key']}:label", "place": f"Name of {s['label']}", "text": s["label"]})
        out.append({"ref": f"series:{s['key']}:color", "place": f"Colour of {s['label']}", "text": s.get("color", "")})
    x = spec["xKey"]
    for i, row in enumerate(spec["data"]):
        out.append({"ref": f"data:{i}:{x}", "place": f"Point {i + 1}", "text": _shown(row.get(x))})
        for s in spec["series"]:
            if s["key"] != x:
                out.append(
                    {"ref": f"data:{i}:{s['key']}", "place": f"{s['label']}, {_shown(row.get(x))}", "text": _shown(row.get(s["key"]))}
                )
    return out


def _number(text: str) -> float | None:
    plain = re.sub(r"[,\s$\u20ac\u00a3%x]", "", text)
    if plain.startswith("(") and plain.endswith(")"):
        plain = "-" + plain[1:-1]
    try:
        value = float(plain)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def _has_non_finite(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(_has_non_finite(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_non_finite(v) for v in value)
    return False


def apply_chart_edits(content: str, edits: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    spec = json.loads(content)
    current = {b["ref"]: b for b in chart_blocks(content)}
    done: set[str] = set()
    outcomes: list[dict[str, Any]] = []
    inserts: list[tuple[int, dict]] = []
    for e in edits:
        if not isinstance(e, dict):
            outcomes.append({"status": "refused", "reason": BAD_EDIT, "place": "", "before": "", "after": ""})
            continue
        ref, old, new = _edit_str(e, "ref"), _edit_str(e, "old"), _edit_str(e, "new").strip()
        at = current.get(ref)
        out = {"status": "refused", "reason": GONE, "place": at["place"] if at else "", "before": old, "after": new}
        outcomes.append(out)
        action = e.get("action")
        if action is not None and action not in _VALID_ACTIONS:
            out["reason"] = BAD_ACTION
            continue
        if at is None:
            continue
        same = at["text"].strip() == old.strip() or (
            ref.startswith("data:") and _number(old) is not None and _number(old) == _number(at["text"])
        )
        if not same:
            continue
        parts = ref.split(":", 2)
        if action == "insert_after":
            try:
                row = json.loads(new)
            except ValueError:
                row = None
            if parts[0] != "data" or not isinstance(row, dict) or _has_non_finite(row):
                out["reason"] = "A new point needs a label and its values."
                continue
            inserts.append((int(parts[1]), row))
            out.update(status="applied", reason="", before="", place=f"After {at['place']}")
            continue
        if ref in done:
            out["reason"] = OVERLAP
            continue
        if parts[0] == "data":
            value: Any = new
            if parts[2] != spec["xKey"] or isinstance(spec["data"][int(parts[1])].get(parts[2]), (int, float)):
                value = _number(new)
                if value is None:
                    out["reason"] = "The new value isn't a number."
                    continue
            spec["data"][int(parts[1])][parts[2]] = value
        elif parts[0] == "series":
            target = next((s for s in spec["series"] if s["key"] == parts[1]), None)
            if target is None:
                continue
            target[parts[2]] = new
        else:
            spec[ref] = new
        done.add(ref)
        out.update(status="applied", reason="")
    for index, row in sorted(inserts, key=lambda p: p[0], reverse=True):
        spec["data"].insert(index + 1, row)
    return json.dumps(spec, ensure_ascii=False, allow_nan=False), outcomes
