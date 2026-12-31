from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from typing import Any

from conclave_labels import Label
from conclave_policy import intern_label
from fastapi import HTTPException

from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.documents.artifacts.render_modes import (
    MAX_CHART_DATA_ROWS,
    MAX_CHART_SERIES,
    MAX_INLINE_ARTIFACT_BYTES,
    VALID_CHART_TYPES,
)
from session_svc.files.uploads.known_files import _division_upload_labels

_INVISIBLE_FILLER_CHARS = frozenset(
    {"\u2800", "\u3164", "\u115f", "\u1160", "\uffa0", "\u034f", "\ufe0e", "\ufe0f"}
)


def _has_visible_text(text: str) -> bool:
    """Return True iff text contains at least one visible (non-whitespace, non-zero-width/filler/combining-only) char."""
    for ch in text:
        if ch.isspace() or ch in _INVISIBLE_FILLER_CHARS:
            continue
        if unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Co", "Cn", "Zs", "Zl", "Zp", "Mn"):
            continue
        return True
    return False


def _validate_clean_strings(value: Any, *, max_depth: int = 32) -> None:
    """B3/M4/M13/MEDIUM-4: Recursively reject NUL bytes, lone surrogates, NaN/Infinity, and depth > 32 (400, never 500)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    steps = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise HTTPException(400, f"request payload exceeds maximum nesting depth ({max_depth})")
        steps += 1
        if steps > 50_000:
            raise HTTPException(400, "request payload exceeds maximum nesting complexity")
        if isinstance(cur, str):
            if "\x00" in cur:
                raise HTTPException(400, "NUL bytes are not permitted in text fields")
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise HTTPException(400, "invalid Unicode surrogate in text field") from exc
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise HTTPException(400, "non-finite float (NaN/Infinity) is not permitted")
        elif isinstance(cur, dict):
            nd = depth + 1
            for k, v in cur.items():
                stack.append((k, nd))
                stack.append((v, nd))
        elif isinstance(cur, (list, tuple)):
            nd = depth + 1
            for item in cur:
                stack.append((item, nd))


def _validate_flat_anchor(anchor: dict[str, Any]) -> None:
    """B3: Require comment anchors to be a flat map of scalar values (prevents recursive serialization 500s)."""
    if len(anchor) > 16:
        raise HTTPException(400, "comment anchor may contain at most 16 fields")
    for k, v in anchor.items():
        if not isinstance(k, str) or len(k) > 64:
            raise HTTPException(400, "comment anchor keys must be strings up to 64 characters")
        if not isinstance(v, (str, int, float, bool, type(None))):
            raise HTTPException(
                400, "comment anchor values must be scalar (string, number, boolean, or null)"
            )
        if isinstance(v, str) and len(v) > 256:
            raise HTTPException(400, "comment anchor string values must be at most 256 characters")
        if isinstance(v, float) and not math.isfinite(v):
            raise HTTPException(400, "comment anchor values must be finite numbers")


def _reject_nul(*values: Any) -> None:
    for v in values:
        if v is not None:
            _validate_clean_strings(v)


def _validate_chart_spec(raw: str) -> str:
    """Validate and canonicalize a structured Conclave Chart JSON spec (rejects NaN/Infinity/deep nesting/huge ints)."""
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError, OverflowError) as exc:
        raise HTTPException(400, f"invalid chart JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise HTTPException(400, "chart spec must be a JSON object")
    _validate_clean_strings(obj)
    ctype = str(obj.get("type") or "bar").strip().lower()
    if ctype not in VALID_CHART_TYPES:
        raise HTTPException(400, f"unsupported chart type '{ctype}'; allowed: {sorted(VALID_CHART_TYPES)}")
    title = str(obj.get("title") or "").strip()[:160]
    subtitle = str(obj.get("subtitle") or "").strip()[:240]
    y_label = str(obj.get("yLabel") or obj.get("y_label") or "").strip()[:64]
    value_prefix = str(obj.get("valuePrefix") or obj.get("value_prefix") or "").strip()[:16]
    value_suffix = str(obj.get("valueSuffix") or obj.get("value_suffix") or "").strip()[:16]
    notes = str(obj.get("notes") or "").strip()[:500]

    raw_data = obj.get("data")
    if not isinstance(raw_data, list) or not raw_data:
        raise HTTPException(400, "chart spec requires a non-empty 'data' array")
    if len(raw_data) > MAX_CHART_DATA_ROWS:
        raise HTTPException(400, f"chart data exceeds {MAX_CHART_DATA_ROWS} rows")

    raw_series = obj.get("series")
    if not isinstance(raw_series, list) or not raw_series:
        raise HTTPException(400, "chart spec requires a non-empty 'series' array")
    if len(raw_series) > MAX_CHART_SERIES:
        raise HTTPException(400, f"chart spec supports at most {MAX_CHART_SERIES} series")

    clean_series: list[dict[str, Any]] = []
    series_keys: set[str] = set()
    for s in raw_series:
        if not isinstance(s, dict) or not str(s.get("key") or "").strip():
            raise HTTPException(400, "each chart series entry requires a non-empty 'key'")
        k = str(s["key"]).strip()[:64]
        if k in series_keys:
            continue
        series_keys.add(k)
        entry: dict[str, Any] = {"key": k, "label": str(s.get("label") or k).strip()[:80]}
        if (
            s.get("color")
            and isinstance(s["color"], str)
            and re.match(r"^#[0-9a-fA-F]{3,8}$", s["color"].strip())
        ):
            entry["color"] = s["color"].strip()
        clean_series.append(entry)

    raw_x = obj.get("xKey") or obj.get("x_key")
    if isinstance(raw_x, str) and raw_x.strip():
        x_key = raw_x.strip()[:64]
    else:
        first_row = raw_data[0] if isinstance(raw_data[0], dict) else {}
        inferred = next(
            (
                str(k).strip()[:64]
                for k in first_row
                if str(k) not in series_keys and str(k) not in ("isTotal", "is_total", "note")
            ),
            "label",
        )
        x_key = inferred or "label"

    def _safe_float(val: Any, label: str) -> float:
        if isinstance(val, bool):
            raise HTTPException(400, f"non-numeric value for {label}")
        try:
            f = float(val)
        except (TypeError, ValueError, OverflowError) as exc:
            raise HTTPException(400, f"invalid numeric value for {label}") from exc
        if not math.isfinite(f):
            raise HTTPException(400, f"non-finite numeric value for {label}")
        return round(f, 6)

    clean_data: list[dict[str, Any]] = []
    for row in raw_data:
        if not isinstance(row, dict):
            raise HTTPException(400, "each chart data row must be an object")
        out_row: dict[str, Any] = {}
        x_val = row.get(x_key)
        if isinstance(x_val, (int, float)) and not isinstance(x_val, bool):
            out_row[x_key] = _safe_float(x_val, f"xKey '{x_key}'")
        else:
            out_row[x_key] = str(x_val if x_val is not None else "")[:80]
        if row.get("isTotal") or row.get("is_total"):
            out_row["isTotal"] = True
        if row.get("note"):
            out_row["note"] = str(row["note"])[:160]
        for sk in series_keys:
            v = row.get(sk)
            if v is None:
                continue
            out_row[sk] = _safe_float(v, f"series '{sk}'")
        clean_data.append(out_row)

    normalized = {
        "type": ctype,
        "title": title,
        "subtitle": subtitle,
        "xKey": x_key,
        "yLabel": y_label,
        "valuePrefix": value_prefix,
        "valueSuffix": value_suffix,
        "series": clean_series,
        "data": clean_data,
        **({"notes": notes} if notes else {}),
    }
    return json.dumps(normalized, separators=(",", ":"), allow_nan=False, ensure_ascii=False)


def _sanitize_content(conn, render_mode: str, content: str, *metadata_fields: str) -> tuple[str, str]:
    _reject_nul(content, *metadata_fields)
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_INLINE_ARTIFACT_BYTES:
        raise HTTPException(413, f"interactive artifact exceeds {MAX_INLINE_ARTIFACT_BYTES // 1024} KB limit")
    if not content.strip():
        raise HTTPException(400, "artifact content cannot be empty")
    raw_content = content
    if render_mode == "chart":
        content = _validate_chart_spec(content)
    blocked = _scan_inline_dlp(conn, raw_content, content, *metadata_fields)
    if blocked:
        raise HTTPException(403, blocked)
    sha = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
    return content, sha


def _task_taint_labels(conn, task: dict, space: dict) -> list[int]:
    """Compute authoritative high-water-mark labels for a task from read_log + prompt + room admission (P1-C3)."""
    from session_svc.governance.content_guard.admission import space_admission_labels

    rows = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s order by label_id",
        (task["root_task_id"],),
    ).fetchall()
    lids = {int(r["label_id"]) for r in rows}
    for pm in conn.execute(
        "select label_ids from message where task_id = %s and kind = 'task'",
        (task["root_task_id"],),
    ).fetchall():
        lids |= {int(x) for x in (pm.get("label_ids") or [])}
    lids |= set(_division_upload_labels(conn, space))
    lids |= set(space_admission_labels(conn, space))
    if not lids:
        lids.add(int(intern_label(conn, Label.of([], []))))
    return sorted(lids)
