from __future__ import annotations

import re

from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.excerpts import _words
from session_svc.claims.hits.positions import _ClaimSubject
from session_svc.claims.inline_math.metrics import _strip_clause_literals
from session_svc.claims.inline_math.vocabulary import _INLINE_LEVEL_BEFORE_TARGET_RE

_INLINE_BASE_DATE_BEFORE_RE = re.compile(
    r"\b(?:vs\.?|versus|from|since|against|compared\s+(?:to|with)|over|on|after|before|until|by)\s*$",
    re.IGNORECASE,
)


_AGAINST_RE = re.compile(
    r"^[^.;,()\d]{0,40}?\b(?:vs\.?|versus|against|relative\s+to|compared\s+(?:to|with)|than)\s+(?P<base>[^.;,()]*)",
    re.IGNORECASE,
)


_EARLIER_PERIOD_WORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "same",
        "prior",
        "previous",
        "preceding",
        "last",
        "year",
        "years",
        "quarter",
        "quarters",
        "month",
        "months",
        "half",
        "period",
        "earlier",
        "ago",
        "before",
        "in",
        "of",
        "for",
        "its",
        "and",
        "fiscal",
        "calendar",
        "financial",
        "twelve",
        "nine",
        "six",
        "three",
        "pcp",
    ]
)


_VAGUE_BASE_WORDS = frozenset(
    "level levels figure figures actual actuals result results comparable corresponding time this".split()
)


_OTHER_BASE_WORDS = frozenset(
    [
        "guidance",
        "budget",
        "budgeted",
        "plan",
        "planned",
        "target",
        "targets",
        "forecast",
        "forecasts",
        "consensus",
        "estimate",
        "estimates",
        "expectations",
        "street",
        "peers",
        "peer",
        "sector",
        "industry",
        "market",
        "benchmark",
        "index",
        "covenant",
    ]
)


def _measured_against_other(text: str, start: int, end: int) -> bool:
    """Whether a change is given against something other than an earlier period: "up 25% vs. guidance". What it comes to
    from one period to the next then says nothing about it."""
    m = _AGAINST_RE.match(text[end:]) if end > 0 else None
    if m is None:
        return False
    base = [
        w.removesuffix("'s")
        for w in _words(_strip_clause_literals(re.sub(r"[-–]", " ", m["base"].replace("’", "'"))))
    ]
    if any(w in _VAGUE_BASE_WORDS for w in base) and not (
        dates_in(m["base"]) or any(w in _EARLIER_PERIOD_WORDS for w in base)
    ):
        return True
    known = (
        _EARLIER_PERIOD_WORDS | _VAGUE_BASE_WORDS | {w.removesuffix("'s") for w in _words(text[:start])}
    ) - _OTHER_BASE_WORDS
    return any(w not in known for w in base)


def _target_date_is_base_ref(subj: _ClaimSubject, d: DateMention) -> bool:
    """True when a target clause's date names a comparison base (`up 25% vs FY2023`, `from FY2022`) rather than the target period."""
    src_txt = subj.own_near or subj.near
    pos = src_txt.find(d.raw)
    if pos <= 0:
        return False
    return bool(_INLINE_BASE_DATE_BEFORE_RE.search(src_txt[:pos]))


def _has_level_cue_before_target(subj: _ClaimSubject, target: Figure) -> bool:
    """True when level-indicating words ('from', 'to', 'at', 'reached', 'standing', etc.) sit directly before target (H-2)."""
    pos = subj.near.find(target.raw)
    if pos <= 0:
        return False
    before = subj.near[:pos]
    return bool(_INLINE_LEVEL_BEFORE_TARGET_RE.search(before))
