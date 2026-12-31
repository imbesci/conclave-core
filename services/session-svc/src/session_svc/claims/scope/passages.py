from __future__ import annotations

import re

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.evidence.figures import figures_in
from session_svc.claims.excerpts import _stem
from session_svc.claims.inline_math.vocabulary import _INLINE_GRAMMAR_WORDS
from session_svc.claims.subjects.names import names_in, owners_in

_GENERIC_DOC_TITLE_WORDS = frozenset(
    {
        "annual",
        "quarterly",
        "financial",
        "report",
        "reports",
        "statement",
        "statements",
        "result",
        "results",
        "filing",
        "filings",
        "summary",
        "overview",
        "data",
        "table",
        "document",
        "memo",
        "memorandum",
        "presentation",
        "update",
        "review",
        "release",
        "earnings",
        "10",
        "k",
        "q",
        "10k",
        "10q",
        "pack",
        "deck",
        "model",
        "sheet",
        "workbook",
        "account",
        "accounts",
        "credit",
        "term",
        "balance",
        "management",
        "income",
        "cash",
        "flow",
        "p",
        "l",
    }
)


_PROSE_SCOPE_IGNORE = _INLINE_GRAMMAR_WORDS | frozenset(
    {
        "totaled",
        "totalled",
        "stood",
        "standing",
        "reached",
        "remained",
        "reported",
        "recorded",
        "posted",
        "held",
        "carried",
        "amounted",
        "came",
        "equaled",
        "equalled",
        "equals",
        "at",
        "to",
        "from",
        "about",
        "approx",
        "approximately",
        "around",
        "its",
        "also",
        "then",
    }
)


_SCOPE_NUM_MARKER_RE = re.compile(
    r"\b(fund|store|tranche|series|class|tier|facility|loan|pool|portfolio|property|asset|site|plant|branch|"
    r"unit|division|segment|group|entity|account|sub|subsidiary)\s+([a-z0-9][a-z0-9.-]*)\b",
    re.IGNORECASE,
)


_SCOPE_ROLE_SUBJECT_RE = re.compile(
    r"\b(borrower|issuer|obligor|guarantor|company|entity|client|customer|tenant|subsidiary|sponsor|parent|"
    r"segment|division|group|arm|region|geography)\s*[:\-–—]?\s*([a-z][a-z0-9&-]{1,30}(?:\s+[a-z][a-z0-9&-]{1,20})?)",
    re.IGNORECASE,
)


_SCOPE_QUAL_MARKER_RE = re.compile(
    r"\b(restricted|unrestricted|consolidated|standalone|unconsolidated|pro[\s-]?forma|discontinued|continuing)\b",
    re.IGNORECASE,
)


def _extract_passage_scope_fp(text: str) -> frozenset[str]:
    """M-2: Extract generic entity/fund/tranche/group/role scope markers (including lowercase `borrower acme`,
    `Fund 1`, `restricted`/`unrestricted`) so distinct docs with different subjects never combine."""
    out: set[str] = set()
    for m in _SCOPE_NUM_MARKER_RE.finditer(text):
        noun, val = m.group(1).casefold(), m.group(2).casefold()
        if val not in _INLINE_GRAMMAR_WORDS and val not in (
            "was",
            "were",
            "is",
            "are",
            "of",
            "in",
            "for",
            "at",
        ):
            out.add(f"num:{noun}:{val}")
    for m in _SCOPE_ROLE_SUBJECT_RE.finditer(text):
        role = m.group(1).casefold()
        subj = " ".join(w.casefold() for w in m.group(2).split() if w.casefold() not in _PROSE_SCOPE_IGNORE)
        if subj:
            out.add(f"role:{role}:{subj}")
    for m in _SCOPE_QUAL_MARKER_RE.finditer(text):
        out.add("qual:" + re.sub(r"[\s-]+", "_", m.group(1).casefold()))
    return frozenset(out)


_SAME_SENT_SPLIT_RE = re.compile(
    r"\s*(?:,\s*(?:and|while|whereas|but)\b|\b(?:and|while|whereas|but)\b|,)\s*", re.IGNORECASE
)


_CONTRAST_CONJ_RE = re.compile(r"\b(?:while|whereas|but)\b", re.IGNORECASE)


_PURE_UNIT_CAPTION_RE = re.compile(
    r"^\s*\(?\s*(?:amounts?|figures?|values?|dollars?)?\s*(?:in\s+)?(?:[$€£¥]|usd|eur|gbp)?\s*"
    r"(?:in\s+)?(?:thousands?|millions?|billions?|trillions?|'?000s?|mm|mn|bn|tn|%)\s*\)?\s*$",
    re.IGNORECASE,
)


def _has_metric_figure(txt: str) -> bool:
    """True when ``txt`` contains a reported metric figure (currency, unit, decimal, or >= 1,000) rather than a
    small plain scope ordinal like ``Fund 1``, ``Store 12``, or ``Tranche 2``."""
    cleaned = _strip_dates_only(txt)
    return any(
        f.has_unit
        or f.has_currency
        or f.kind != "amount"
        or f.step < 1
        or abs(f.value) >= 1000
        or "," in f.raw
        for f in figures_in(cleaned)
    )


def _strip_dates_only(txt: str, *, erase_fig_raw: str = "") -> str:
    """Erase ONLY date mentions (and optionally one matched figure token) — KEEPING non-year numbers like
    `Fund 1` vs `Fund 2`, `Store 12` vs `Store 14`, `Tranche 1` vs `Tranche 2` (H-1)."""
    spans: list[tuple[int, int]] = [(dm.start, dm.end) for dm in dates_in(txt)]
    if erase_fig_raw:
        for fg in figures_in(txt):
            if fg.raw == erase_fig_raw:
                spans.append((fg.start, fg.end))
    if not spans:
        return txt
    spans.sort()
    merged: list[list[int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    parts: list[str] = []
    cur = 0
    for s, e in merged:
        parts.append(txt[cur:s])
        parts.append(" ")
        cur = e
    parts.append(txt[cur:])
    return "".join(parts)


def _norm_scope_tokens(txt: str, *, erase_fig_raw: str = "") -> frozenset[str]:
    """H-1: Stemmed scope tokens with dates stripped and non-year numbers PRESERVED (`Fund 1` != `Fund 2`,
    `Store 12` != `Store 14`, `Tranche 1` != `Tranche 2`)."""
    cleaned = _strip_dates_only(txt, erase_fig_raw=erase_fig_raw)
    out: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        low = m.group(0).casefold()
        if low in _INLINE_GRAMMAR_WORDS:
            continue
        out.add(_stem(low) if low.isalpha() and len(low) >= 4 else low)
    return frozenset(out)


def _norm_source_tokens(txt: str) -> frozenset[str]:
    return _norm_scope_tokens(txt)


def _source_entities_or_segments(txt: str, *, ignore_tokens: frozenset[str] = frozenset()) -> frozenset[str]:
    cleaned = _strip_dates_only(txt)
    ents = names_in(cleaned, sure=False) | owners_in(cleaned)
    geo = {
        m.group(0).casefold()
        for m in re.finditer(r"\b(?:us|usa|eu|uk|emea|apac|latam)\b", cleaned, re.IGNORECASE)
    }
    ignore = (
        _INLINE_GRAMMAR_WORDS
        | ignore_tokens
        | frozenset({"usd", "eur", "gbp", "fy", "ltm", "ytd", "m", "b", "k"})
    )
    return frozenset(e for e in (ents | geo) if e not in ignore)


def _substantive_caption_tokens(captions: tuple[str, ...]) -> tuple[frozenset[str], ...]:
    out: list[frozenset[str]] = []
    for cap in captions:
        if not cap or _PURE_UNIT_CAPTION_RE.match(cap):
            continue
        toks = _norm_scope_tokens(cap)
        if toks:
            out.append(toks)
    return tuple(out)
