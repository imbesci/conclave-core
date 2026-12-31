from __future__ import annotations

import re

from session_svc.claims.excerpts import _stem
from session_svc.claims.vocabulary import _DOWN, _UP

_INLINE_UP = _UP - {"profit", "growth"}


_INLINE_DOWN = _DOWN - {"loss", "losses", "lost"}


_INLINE_TARGET_DIR_WORDS = frozenset(
    {
        *_INLINE_UP,
        *_INLINE_DOWN,
    }
)


_INLINE_CHANGE_WORDS = frozenset(
    {
        *_INLINE_UP,
        *_INLINE_DOWN,
        "change",
        "changed",
        "delta",
        "diff",
        "difference",
        "vs",
        "versus",
        "compared",
    }
)


_INLINE_CHANGE_STEMS_CACHE: frozenset[str] | None = None


_INLINE_GRAMMAR_WORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "was",
        "were",
        "is",
        "are",
        "of",
        "in",
        "for",
        "and",
        "by",
        "as",
        "on",
        "with",
        "giving",
        "versus",
        "vs",
        "so",
        "had",
        "has",
        "have",
        "that",
        "this",
        "million",
        "billion",
        "thousand",
        "percent",
        "pct",
    }
)


_INLINE_LEVEL_BEFORE_TARGET_RE = re.compile(
    r"\b(?:from|to|at|reached|standing|stood|totaled|totalled|remained)\s*$",
    re.IGNORECASE,
)


_INLINE_INFINITIVE_CHANGE_RE = re.compile(
    r"\bto\s+(?:rise|grow|increase|fall|decline|drop|decrease|reach)\b",
    re.IGNORECASE,
)


_INLINE_FORECAST_WORDS = frozenset(
    {
        "forecast",
        "forecasts",
        "forecasted",
        "forecasting",
        "expect",
        "expects",
        "expected",
        "expecting",
        "expectation",
        "expectations",
        "estimate",
        "estimates",
        "estimated",
        "projected",
        "projection",
        "projections",
        "projects",
        "consensus",
        "guidance",
        "guided",
        "target",
        "targets",
        "targeting",
        "targeted",
        "budget",
        "budgeted",
        "planned",
        "plans",
        "anticipate",
        "anticipates",
        "anticipated",
        "outlook",
        "will",
        "would",
        "should",
        "shall",
        "may",
        "might",
        "could",
        "can",
        "likely",
        "potential",
        "hypothetical",
        "assumes",
        "assumed",
        "assuming",
        "scenario",
        "downside",
        "upside",
        "next",
        "forward",
        "future",
    }
)


_INLINE_ANNUALIZE_WORDS = frozenset(
    {
        "annualized",
        "annualised",
        "annually",
        "cagr",
        "yearly",
        "pa",
        "annum",
        "quarterly",
        "monthly",
    }
)


_INLINE_ANNUALIZE_PHRASE_RE = re.compile(
    r"\b(?:per\s+(?:year|annum|quarter|month)|a\s+(?:year|quarter|month)|each\s+(?:year|quarter|month)"
    r"|every\s+(?:year|quarter|month)|run[\s-]rate)\b"
    r"|(?<!\w)p\.?\s*a\.?(?!\w)|/\s*(?:year|yr|quarter|qtr|month|mo)\b",
    re.IGNORECASE,
)


_INLINE_BOUND_PHRASE_RE = re.compile(
    r"\b(?:more\s+than|less\s+than|or\s+more|or\s+less|up\s+to|at\s+least|at\s+most|over|under|above|below"
    r"|exceed(?:s|ed|ing)?|nearly|roughly|approx(?:imately)?)\b|[<>≤≥?~≈±]|(?<=\S)\*(?=\s|$|[.,;:])|\d\s*%\s*\+",
    re.IGNORECASE,
)


def _inline_change_stems() -> frozenset[str]:
    global _INLINE_CHANGE_STEMS_CACHE
    if _INLINE_CHANGE_STEMS_CACHE is None:
        _INLINE_CHANGE_STEMS_CACHE = frozenset(_stem(w) for w in _INLINE_CHANGE_WORDS)
    return _INLINE_CHANGE_STEMS_CACHE
