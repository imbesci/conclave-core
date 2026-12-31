from __future__ import annotations

import re

from session_svc.claims.clauses import _has_exclusion, _has_negation
from session_svc.claims.evidence.dates import DateMention
from session_svc.claims.excerpts import _stem, _words
from session_svc.claims.hits.positions import _ClaimSubject
from session_svc.claims.inline_math.metrics import _strip_clause_literals
from session_svc.claims.inline_math.vocabulary import (
    _INLINE_ANNUALIZE_PHRASE_RE,
    _INLINE_ANNUALIZE_WORDS,
    _INLINE_BOUND_PHRASE_RE,
    _INLINE_FORECAST_WORDS,
    _INLINE_GRAMMAR_WORDS,
    _INLINE_INFINITIVE_CHANGE_RE,
    _INLINE_TARGET_DIR_WORDS,
)
from session_svc.claims.periods.comparing import _date_granularity, _date_interval
from session_svc.claims.periods.patterns import (
    _INLINE_LEFTOVER_PERIOD_RE,
    _INLINE_MOM_RE,
    _INLINE_PP_RE,
    _INLINE_QOQ_RE,
    _INLINE_YOY_RE,
)


def _gap_clean_for_trailing_delta(
    text: str,
    pair_end: int,
    target_start: int,
    pair_sig: frozenset[str],
    *,
    allow_pp_words: bool = False,
) -> bool:
    """H-A: When a trailing delta clause has no metric of its own (`sigt` empty), verify the entire span from the
    end of the pair's last figure/date to the target contains ONLY grammar, direction/cadence words, or the pair's
    own metric — never an intervening un-numbered metric like `and EBITDA grew strongly, up 25%`!"""
    if target_start < pair_end:
        return False
    gap = text[pair_end:target_start]
    if ";" in gap:
        return False
    cleaned = _strip_clause_literals(gap, strip_cadence=True)
    if allow_pp_words:
        cleaned = _INLINE_PP_RE.sub(" ", cleaned)
    allowed_raw = (
        _INLINE_GRAMMAR_WORDS
        | _INLINE_TARGET_DIR_WORDS
        | {"change", "changed", "delta", "diff", "difference"}
        | pair_sig
    )
    allowed_stems = frozenset(_stem(w) if w.isalpha() and len(w) >= 4 else w for w in allowed_raw)
    for m in re.finditer(r"[^\W_]+", cleaned):
        low = m.group(0).casefold()
        st = _stem(low) if low.isalpha() and len(low) >= 4 else low
        if low not in allowed_raw and st not in allowed_stems:
            return False
    return True


def _chronological_order(subj1: _ClaimSubject, subj2: _ClaimSubject) -> int:
    """Compare two operand subjects chronologically: ``-1`` if ``subj1 < subj2``, ``1`` if ``subj2 < subj1``, ``0`` if missing/equal/ambiguous/different period length."""
    if len(subj1.own_dates) != 1 or len(subj2.own_dates) != 1:
        return 0
    d1, d2 = subj1.own_dates[0], subj2.own_dates[0]
    if _date_granularity(d1) != _date_granularity(d2):
        return 0
    iv1, iv2 = _date_interval(d1), _date_interval(d2)
    if iv1 is None or iv2 is None:
        return 0
    if iv1[1] < iv2[0]:
        return -1
    if iv2[1] < iv1[0]:
        return 1
    return 0


def _cadence_matches(target_subj: _ClaimSubject, d_earlier: DateMention, d_later: DateMention) -> bool:
    """Verify normalized YoY/QoQ/MoM labels match exact period distance and reject leftover year/quarter/month wording."""
    near = target_subj.near
    has_yoy = bool(_INLINE_YOY_RE.search(near))
    has_qoq = bool(_INLINE_QOQ_RE.search(near))
    has_mom = bool(_INLINE_MOM_RE.search(near))
    gran = _date_granularity(d_earlier)
    if has_yoy:
        if d_earlier.year is None or d_later.year is None or d_later.year - d_earlier.year != 1:
            return False
        if gran == "quarter" and d_earlier.quarter != d_later.quarter:
            return False
        if gran == "month" and d_earlier.month != d_later.month:
            return False
        if gran == "half" and d_earlier.half != d_later.half:
            return False
        if gran == "day" and (d_earlier.month != d_later.month or d_earlier.day != d_later.day):
            return False
    if has_qoq:
        if (
            gran != "quarter"
            or d_earlier.year is None
            or d_later.year is None
            or d_earlier.quarter is None
            or d_later.quarter is None
        ):
            return False
        if (d_later.year * 4 + d_later.quarter) - (d_earlier.year * 4 + d_earlier.quarter) != 1:
            return False
    if has_mom:
        if (
            gran != "month"
            or d_earlier.year is None
            or d_later.year is None
            or d_earlier.month is None
            or d_later.month is None
        ):
            return False
        if (d_later.year * 12 + d_later.month) - (d_earlier.year * 12 + d_earlier.month) != 1:
            return False
    rem = _INLINE_YOY_RE.sub(" ", near)
    rem = _INLINE_QOQ_RE.sub(" ", rem)
    rem = _INLINE_MOM_RE.sub(" ", rem)
    for dm in target_subj.own_dates:
        rem = rem.replace(dm.raw, " ")
    return not _INLINE_LEFTOVER_PERIOD_RE.search(rem)


def _has_trailing_qualifier(gap: str) -> bool:
    """H4: Reject orphaned trailing qualifiers sitting between a figure and the next figure's clause
    (e.g. ``, on a constant currency basis,``, ``, excluding leases,``, ``if the merger closes,``, ``, annualized,``)."""
    if not gap or not gap.strip():
        return False
    if _has_exclusion(gap) or _has_negation(gap):
        return True
    cleaned = _strip_clause_literals(gap, strip_cadence=True)
    return bool(re.search(r"[^\W_]+", cleaned))


def _has_forecast_annualize_or_bound(subj: _ClaimSubject) -> bool:
    if _has_trailing_qualifier(subj.trailing_gap):
        return True
    words = subj.close_mine | set(_words(subj.near))
    if (words & _INLINE_FORECAST_WORDS) or (words & _INLINE_ANNUALIZE_WORDS):
        return True
    if _INLINE_ANNUALIZE_PHRASE_RE.search(subj.near) or _INLINE_INFINITIVE_CHANGE_RE.search(subj.near):
        return True
    without_cadence = _INLINE_MOM_RE.sub(" ", _INLINE_QOQ_RE.sub(" ", _INLINE_YOY_RE.sub(" ", subj.near)))
    return bool(_INLINE_BOUND_PHRASE_RE.search(without_cadence))
