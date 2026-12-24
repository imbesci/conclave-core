"""Deterministic checks that a quote or figure really is in the source it cites.

Every feature that shows a citation (review grids, verified answers, monitors) uses this, so "supported" means the same
thing everywhere. No model is involved: a model may propose a quote, but this decides whether the source contains it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from conclave_contracts import EvidenceRef

QuoteMatch = Literal["exact", "close", "missing", "no_source"]

_SCALES = {
    "k": 3, "thousand": 3, "m": 6, "mm": 6, "mn": 6, "million": 6, "b": 9, "bn": 9, "billion": 9, "t": 12, "tn": 12,
    "trillion": 12,
}  # fmt: skip
_NUMBER_RE = re.compile(
    r"""(?<![\w.])
    (?P<neg>\(|-|−|–(?=\$?\d))?\s*
    (?P<cur>[$€£¥]|USD|EUR|GBP)?\s*
    (?P<neg2>-|−)?
    (?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)
    \s*(?P<unit>%|percent\b|per\s?cent\b|bps\b|basis\spoints\b|x\b|(?:thousand|million|billion|trillion|mm|mn|bn|tn|[kmbt])\b)?
    """,
    re.IGNORECASE | re.VERBOSE,
)


@dataclass(frozen=True)
class Figure:
    """A number as written: ``$1.18B`` is value 1180000000 to the nearest 10000000, kind ``amount``."""

    value: Decimal
    step: Decimal  # size of the last digit shown, i.e. how precisely it was written
    kind: Literal["amount", "percent", "multiple"]
    has_unit: bool  # a scale (M, bn), %, bps or x was written next to it
    has_currency: bool
    raw: str


def normalize(text: str) -> str:
    """Fold case, quotes, dashes, ligatures, soft hyphens and spacing, which differ between a PDF and a quote of it."""
    t = unicodedata.normalize("NFKC", text or "").replace("\u00ad", "")
    t = t.translate(str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": "-", "−": "-", "‐": "-"}))
    t = re.sub(r"(\w)-\s*\n\s*(\w)", r"\1\2", t)
    return re.sub(r"\s+", " ", t).strip().casefold()


def figures_in(text: str) -> list[Figure]:
    """Every number in ``text`` with its scale and unit applied. Basis points become percent (50 bps is 0.5%)."""
    out: list[Figure] = []
    for m in _NUMBER_RE.finditer(unicodedata.normalize("NFKC", text or "")):
        digits = m["num"].replace(",", "")
        try:
            value = Decimal(digits)
        except InvalidOperation:
            continue
        step = Decimal(1).scaleb(-len(digits.split(".")[1])) if "." in digits else Decimal(1)
        unit = re.sub(r"\s", "", (m["unit"] or "").casefold())
        kind: Literal["amount", "percent", "multiple"] = "amount"
        if unit in ("%", "percent"):
            kind = "percent"
        elif unit in ("bps", "basispoints"):
            kind, value, step = "percent", value / 100, step / 100
        elif unit == "x":
            kind = "multiple"
        elif unit in _SCALES:
            value, step = value.scaleb(_SCALES[unit]), step.scaleb(_SCALES[unit])
        closes = m["neg"] == "(" and text[m.end() : m.end() + 1] == ")"
        if closes or m["neg2"] or (m["neg"] and m["neg"] != "("):
            value = -value
        out.append(Figure(value, step, kind, bool(unit), bool(m["cur"]), m[0].strip()))
    return out


def figure_supported(claim: Figure, source: str) -> bool:
    """Whether ``source`` has this figure, allowing the claim to be a rounding of it ("4.1x" for "4.08x").

    Units must agree when both are written. A figure written without one matches any: tables put "$M" or "%" in the
    header, so there "344" can stand for $344M and "18.2" for 18.2%.
    """

    def close(theirs: Decimal, their_step: Decimal, ours: Decimal = claim.value, our_step: Decimal = claim.step) -> bool:
        return abs(theirs - ours) <= (our_step / 2 if our_step >= their_step else 0)

    for f in figures_in(source):
        if f.kind == claim.kind and close(f.value, f.step):
            return True
        if not f.has_unit and claim.has_unit:
            if claim.kind == "amount":
                if any(close(f.value.scaleb(n), f.step.scaleb(n)) for n in (3, 6, 9)):
                    return True
            elif not f.has_currency and close(f.value, f.step):
                return True
        elif f.has_unit and not claim.has_unit:
            if f.kind == "amount":
                if any(close(f.value, f.step, claim.value.scaleb(n), claim.step.scaleb(n)) for n in (3, 6, 9)):
                    return True
            elif not claim.has_currency and close(f.value, f.step):
                return True
    return False


def match_quote(quote: str, source: str) -> QuoteMatch:
    """``exact`` if the source contains the quote apart from spacing and typography, ``close`` if nearly all its words
    appear together in order (a hyphenated line break, a dropped footnote mark) and every number in it is there."""
    q, s = normalize(quote), normalize(source)
    if not s:
        return "no_source"
    if not q:
        return "missing"
    if q in s:
        return "exact"
    words = re.findall(r"[\w.%$]+", q)
    if len(words) < 4:
        return "missing"
    hay = re.findall(r"[\w.%$]+", s)
    span = len(words) + max(2, len(words) // 6)
    best = 0
    for i, w in enumerate(hay):
        if w not in words[:2]:
            continue
        window, cursor, hits = hay[i : i + span], 0, 0
        for word in words:
            if word in window[cursor:]:
                cursor = window.index(word, cursor) + 1
                hits += 1
        best = max(best, hits)
    if best / len(words) < 0.9:
        return "missing"
    return "close" if all(figure_supported(f, source) for f in figures_in(quote)) else "missing"


def source_text(conn, root_task_id: str, ref: EvidenceRef) -> str:
    """What the run actually read from this source. Only sources in the run's own read log count: a citation to
    something it never opened has no text here, and so can never be confirmed."""
    parts: list[str] = []
    rows = conn.execute(
        """select evidence, object_ref from read_log
           where root_task_id = %s and server = %s and evidence <> '{}'::jsonb
             and (object_ref = %s or (%s::text is not null and evidence->>'artifact_id' = %s))
           order by id limit 400""",
        (root_task_id, ref.server, ref.object_ref, ref.artifact_id, ref.artifact_id),
    ).fetchall()
    exact = [r for r in rows if r["object_ref"] == ref.object_ref]
    for r in exact or rows:
        ev = r["evidence"]
        if ref.page is not None and ev.get("page") is not None and int(ev["page"]) != ref.page:
            continue
        parts.append(_flatten(ev))
    return "\n".join(p for p in parts if p)


_NOT_CONTENT = {"kind", "doc_id", "artifact_id", "chunk_id", "uploaded_by", "page", "passage", "code", "cell", "exit_code"}


def _flatten(value: Any) -> str:
    if isinstance(value, dict):
        return "\n".join(_flatten(v) if isinstance(v, (dict, list)) else f"{k}: {v}"
                         for k, v in value.items() if k not in _NOT_CONTENT and v not in (None, ""))  # fmt: skip
    if isinstance(value, list):
        return "\n".join(_flatten(v) for v in value)
    return str(value)


def check_evidence(conn, root_task_id: str, ref: EvidenceRef) -> QuoteMatch:
    """Whether the cited source, as this run read it, contains the quote."""
    return match_quote(ref.quote, source_text(conn, root_task_id, ref))
