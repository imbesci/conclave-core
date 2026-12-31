from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterable, Sequence

from session_svc.claims.evidence.number_patterns import _RANGE_GAP_RE
from session_svc.claims.vocabulary import _CLAUSE_SEP_RE, _DOMAIN_COMPOUNDS_RE, _EXCLUSIONS, _NEGATIONS

_SENT_BREAK_RE = re.compile(r"[.!?]\s+")


_SENT_STOP_RE = re.compile(r"[.!?](?=\s|$)")


def _strip_domain_compounds(text: str) -> str:
    cleaned = re.sub(r"\bno\.\s*\d", " ", text.casefold())
    cleaned = _DOMAIN_COMPOUNDS_RE.sub(" ", cleaned)
    return cleaned.replace("'", "").replace("’", "")


def _has_negation(text: str) -> bool:
    """True when ``text`` contains a truth-inverting negation, breach, or failure cue (defer to checker)."""
    tokens = re.findall(r"[a-z]+", _strip_domain_compounds(text))
    return bool(_NEGATIONS.intersection(tokens))


def _has_exclusion(text: str) -> bool:
    tokens = re.findall(r"[a-z]+", _strip_domain_compounds(text))
    return bool(_EXCLUSIONS.intersection(tokens))


def _clause(
    text: str,
    start: int,
    end: int,
    other_spans: Sequence[tuple[int, int]],
    *,
    other_starts: Sequence[int] | None = None,
    max_span_len: int = 0,
) -> tuple[str, bool, str]:
    """Narrow ``text`` to the clause owning ``[start:end]``; returns ``(clause, clear, lead_subject)``.

    ``lead_subject`` is the text before the first span in the sentence, used only when a trailing parallel clause
    like ``"$344M in FY2025"`` carries no metric words of its own.
    """
    line_lo = text.rfind("\n", 0, start) + 1
    line_hi = text.find("\n", end)
    line_hi = len(text) if line_hi < 0 else line_hi
    sent_lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, line_lo, start)), default=line_lo)
    stop = _SENT_STOP_RE.search(text, end, line_hi)
    sent_hi = stop.end() if stop else line_hi

    lo, hi = sent_lo, sent_hi
    ambiguous = False
    first_span_lo = start
    if other_starts is not None:
        i0 = bisect_left(other_starts, sent_lo - max_span_len)
        span_iter: Iterable[tuple[int, int]] = (other_spans[k] for k in range(i0, len(other_spans)))
    else:
        span_iter = other_spans
    for os_, oe in span_iter:
        if os_ >= sent_hi:
            if other_starts is not None:
                break
            continue
        if (os_, oe) == (start, end) or oe <= sent_lo:
            continue
        first_span_lo = min(first_span_lo, os_)
        if oe <= start:
            between = text[oe:start]
            if _RANGE_GAP_RE.fullmatch(between):
                continue
            pipes = [m for m in _CLAUSE_SEP_RE.finditer(between) if m[0] == "|"]
            seps = list(_CLAUSE_SEP_RE.finditer(between))
            if pipes:
                lo = max(lo, oe + pipes[0].end())
            elif seps:
                lo = max(lo, oe + seps[-1].end())
            else:
                ambiguous = True
        elif os_ >= end:
            between = text[end:os_]
            if _RANGE_GAP_RE.fullmatch(between):
                continue
            sep = _CLAUSE_SEP_RE.search(between)
            if sep:
                hi = min(hi, end + sep.start())
            else:
                ambiguous = True
    lead = text[sent_lo:first_span_lo].strip() if first_span_lo > sent_lo and lo > first_span_lo else ""
    return text[lo:hi].strip(), not ambiguous, lead
