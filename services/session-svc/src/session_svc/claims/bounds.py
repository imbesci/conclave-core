from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Sequence

from session_svc.claims.evidence.figures import Figure
from session_svc.claims.evidence.number_patterns import _RANGE_GAP_RE
from session_svc.claims.hits.positions import _ClaimSubject
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.vocabulary import _DOWN, _TARGET_ROLES, _UP

_MOVE_BEFORE_RE = re.compile(
    r"\b(?:"
    + "|".join(
        sorted(
            _UP
            | _DOWN
            | {"reduced", "reduction", "cut", "raised", "changed", "went", "moved", "improving", "swung"}
        )
    )
    + r")\b",
    re.IGNORECASE,
)


_LOW_END_RE = re.compile(r"\b(?:low|lower|bottom|minimum|at\s+least|starting|from)\b", re.IGNORECASE)


_HIGH_END_RE = re.compile(
    r"\b(?:high|higher|upper|top|maximum|at\s+most|up\s+to|as\s+much\s+as)\b", re.IGNORECASE
)


_BOUND_BEFORE_RE = re.compile(
    r"(?:(?<![-=<>\w/\"'])(?P<over>>=?|≥)|(?P<under><=?|≤|\b(?:up\s+to|as\s+(?:much|many|high)\s+as))|(?P<about>[~≈∼±]))\s*[(\[]?\s*$",
    re.IGNORECASE,
)


_OVER_AFTER_RE = re.compile(r"\+(?!\s?[\d$€£(])")


_BOUND_WORDS = {
    "over": re.compile(
        r"[>≥]|\d\w*%?\+(?!\s?[\d$€£(])|\b(?:over|above|(?:more|greater|higher)\s+than|at\s+least|exceed\w*|or\s+more|minimum|floor)\b",
        re.IGNORECASE,
    ),
    "under": re.compile(
        r"[<≤]|\b(?:up\s+to|as\s+(?:much|many|high)\s+as|under|below|(?:less|lower|(?:no|not)\s+more)\s+than|at\s+most|or\s+less|maximum|cap(?:ped)?)\b",
        re.IGNORECASE,
    ),
    "about": re.compile(
        r"[~≈∼±]|\b(?:about|around|approx\w*|roughly|circa|nearly|almost|some)\b|\bca?\.", re.IGNORECASE
    ),
}


def _bounds_said(text: str) -> frozenset[str]:
    return frozenset(name for name, rx in _BOUND_WORDS.items() if rx.search(text))


def _is_range(text: str, a: tuple[int, int], b: tuple[int, int]) -> bool:
    """Whether two neighbouring figures of one kind are the two ends of a range: "3.5-4.5x", "$340M to $350M". Not
    "fell from 12% to 10%", which says where a figure was and where it is now."""
    gap = text[a[1] : b[0]]
    if not _RANGE_GAP_RE.fullmatch(gap):
        return False
    word = gap.strip().casefold()
    if word not in ("to", "and"):
        return True
    before = text[max(0, a[0] - 80) : a[0]]
    before = before[max((m.end() for m in re.finditer(r"[.;\n]\s", before)), default=0) :]
    if word == "and":
        return before.rstrip().casefold().endswith("between")
    return not _MOVE_BEFORE_RE.search(before)


def _range_ends(text: str, spans: Sequence[tuple[int, int]], kinds: Sequence[str]) -> list[int]:
    out = [0] * len(spans)
    for i in range(len(spans) - 1):
        if (
            0 <= spans[i][1] <= spans[i + 1][0]
            and kinds[i] == kinds[i + 1]
            and _is_range(text, spans[i], spans[i + 1])
        ):
            out[i], out[i + 1] = 1, 2
    return out


def _same_looseness(subj: _ClaimSubject, p: ReadySource, hit: Figure) -> bool:
    """One end of a range, or a limit such as ">4.5x" or "up to $344M", is not the figure itself: the claim has to say
    the same of its own."""
    text = p.source.text
    said = _BOUND_BEFORE_RE.search(text[max(0, hit.start - 14) : hit.start])
    if said and not (
        said.lastgroup == "over" and not text[text.rfind("\n", 0, hit.start) + 1 : hit.start].strip(" >")
    ):
        if said.lastgroup not in subj.bounds:
            return False
    elif _OVER_AFTER_RE.match(text, hit.end) and "over" not in subj.bounds:
        return False
    at = bisect_left(p.figures, hit.start, key=lambda f: f.start)
    around = p.figures[max(0, at - 1) : at + 2]
    mine = next((i for i, f in enumerate(around) if f.start == hit.start), None)
    if mine is None:
        return True
    end = _range_ends(text, [(f.start, f.end) for f in around], [f.kind for f in around])[mine]
    if not end or subj.range_end:
        return end == subj.range_end or not end
    if _LOW_END_RE.search(subj.near) or _HIGH_END_RE.search(subj.near):
        return bool((_LOW_END_RE if end == 1 else _HIGH_END_RE).search(subj.near))
    return bool(subj.close_mine & _TARGET_ROLES)
