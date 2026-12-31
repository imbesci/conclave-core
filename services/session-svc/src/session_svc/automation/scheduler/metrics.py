from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from session_svc.automation.scheduler.principals import (
    _ID_REF_RE,
    _ITEM_LINE_RE,
    _LIST_PREFIX_RE,
    _MAX_EXTRACT_CHARS,
    _MAX_ITEMS,
    _MAX_NUMBERS,
    _NUM_TOKEN_RE,
    _UNIT_MULT,
)


def _normalize_label(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", " ", raw.lower()).strip()
    return cleaned[:48]


def _normalize_bullet_item(raw: str) -> str:
    """Strip numeric quantities from a bullet line so small numeric moves are governed by diff_threshold_pct."""
    without_nums = _NUM_TOKEN_RE.sub("", raw)
    cleaned = re.sub(r"\s+", " ", without_nums).strip(" :-•*()")
    return cleaned.lower()[:160]


def _pick_primary_number(line: str) -> tuple[re.Match[str], float, str] | None:
    """Select the primary numeric metric on a line, preferring currency/unit-bearing tokens over bare years/IDs."""
    best: tuple[int, int, re.Match[str], float, str] | None = None
    for m in _NUM_TOKEN_RE.finditer(line):
        if m.group("p_num") is not None:
            raw_num = m.group("p_num")
            cur = m.group("p_cur")
            unit = (m.group("p_unit") or "").lower()
            neg = True
        else:
            s1, s2 = m.group("sign"), m.group("sign2")
            if s1 and s2:
                continue
            raw_num = m.group("num")
            cur = m.group("cur")
            unit = (m.group("unit") or "").lower()
            neg = (s1 == "-") or (s2 == "-")
        try:
            val = float(raw_num.replace(",", ""))
        except ValueError:
            continue
        if not math.isfinite(val):
            continue
        if unit in _UNIT_MULT:
            val *= _UNIT_MULT[unit]
        if neg:
            val = -val
        if not math.isfinite(val):
            continue
        priority = (2 if cur else 0) + (1 if unit else 0)
        cand = (priority, m.start(), m, val, unit)
        if best is None or (cand[0], cand[1]) > (best[0], best[1]):
            best = cand
    if best is None:
        return None
    return best[2], best[3], best[4]


_NON_DIFF_SOURCE_SERVERS = frozenset({"memory", "skills"})


def extract_metrics(
    summary_text: str,
    sources: list[dict[str, Any]] | None = None,
    *,
    max_chars: int = _MAX_EXTRACT_CHARS,
) -> dict[str, Any]:
    """Deterministically extract cited sources, structured items, labeled numeric metrics, and content hash."""
    text = (summary_text or "")[:max_chars].strip()
    norm_text = re.sub(r"\s+", " ", text).strip()
    digest = "sha256:" + hashlib.sha256(norm_text.encode("utf-8")).hexdigest()

    src_keys = sorted(
        {
            f"{s['server']}:{s['object_ref']}"
            for s in (sources or [])
            if s.get("server") and s.get("object_ref") and s.get("server") not in _NON_DIFF_SOURCE_SERVERS
        }
    )[:_MAX_ITEMS]

    items: set[str] = set()
    numbers: dict[str, float] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_item = _ITEM_LINE_RE.match(line)
        if m_item and len(items) < _MAX_ITEMS:
            norm_item = _normalize_bullet_item(m_item.group(1))
            if norm_item:
                items.add(norm_item)
        for ref in _ID_REF_RE.findall(line):
            if len(items) < _MAX_ITEMS:
                items.add(ref.lower())

        clean_line = _LIST_PREFIX_RE.sub("", line)
        picked = _pick_primary_number(clean_line)
        if picked and len(numbers) < _MAX_NUMBERS:
            m_num, val, unit = picked
            prefix = clean_line[: m_num.start()].strip(" :-•*")
            suffix = clean_line[m_num.end() :].strip(" :-•*")
            key_base = _normalize_label(prefix or suffix)
            if key_base and len(key_base) >= 3:
                key = f"{key_base} ({unit})" if unit in ("%", "bp", "bps", "x") else key_base
                rounded = round(val, 4)
                if math.isfinite(rounded) and key not in numbers:
                    numbers[key] = rounded

    return {
        "content_sha256": digest,
        "sources": src_keys,
        "items": sorted(items)[:_MAX_ITEMS],
        "numbers": numbers,
    }
