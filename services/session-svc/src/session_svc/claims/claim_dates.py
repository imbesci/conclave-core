from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Sequence

from session_svc.claims.clauses import _SENT_BREAK_RE, _SENT_STOP_RE
from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.evidence.headers import TableRowContext
from session_svc.claims.hits.positions import _ClaimSubject, _HitSubject
from session_svc.claims.periods.comparing import _date_granularity, _text_has_non_annual_period
from session_svc.claims.periods.patterns import (
    _DURATION_UNIT_RE,
    _FULL_YEAR_POS_RE,
    _INLINE_SUBANNUAL_WORD_RE,
)
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.vocabulary import _CLAUSE_SEP_RE

_DATE_SEP_RE = re.compile(rf"{_CLAUSE_SEP_RE.pattern}|\(|\b(?:from|to|up|down)\b", re.IGNORECASE)


_COMPARED_RE = re.compile(
    r"\b(?:from|versus|vs|against|compared|than|prior|previous|previously|earlier|last|ago|year-ago|preceding|respectively)\b",
    re.IGNORECASE,
)


_EVENT_DATE_RE = re.compile(
    r"\b(?:after|following|since|before|until|through|by|ahead\s+of|due|matur\w*|expir\w*|dated|signed|clos\w*|effective)"
    r"(?:\s+(?:in|on|at|of|the|end|mid)){0,3}\s*$",
    re.IGNORECASE,
)


def _bind_dates(
    text: str, fig_spans: Sequence[tuple[int, int]], dates: Sequence[tuple[DateMention, tuple[int, int]]]
) -> list[tuple[DateMention, ...]]:
    """The date each figure of one sentence is given for: the one standing next to it, or else the one the sentence
    opened with. Empty when there is none, or the figure is only there to compare with. Several mean any of them."""
    placed = [(d, sp) for d, sp in dates if not _EVENT_DATE_RE.search(text[max(0, sp[0] - 40) : sp[0]])]
    if not placed:
        return [()] * len(fig_spans)
    marks = sorted(
        [(*sp, i, None) for i, sp in enumerate(fig_spans) if sp[0] >= 0] + [(*sp, -1, d) for d, sp in placed],
        key=lambda m: m[:2],
    )
    runs: list[list[tuple[int, int, int, DateMention | None]]] = []
    for m in marks:
        if runs and (runs[-1][-1][3] is None) == (m[3] is None):
            runs[-1].append(m)
        else:
            runs.append([m])
    out: list[tuple[DateMention, ...]] = [()] * len(fig_spans)
    for r, run in enumerate(runs):
        if run[0][3] is not None:
            continue
        before, after = runs[r - 1] if r else [], runs[r + 1] if r + 1 < len(runs) else []
        for near in (before, after):
            if len(near) == len(run) > 1 and not (before and after):
                for m, d in zip(run, near, strict=True):
                    out[m[2]] = (d[3],)
                break
        else:
            prev, nxt = tuple(d[3] for d in before), tuple(d[3] for d in after)
            for k, m in enumerate(run):
                gap = text[run[k - 1][1] if k else (before[-1][1] if before else 0) : m[0]]
                tail = text[
                    m[1] : run[k + 1][0] if k + 1 < len(run) else (after[0][0] if after else len(text))
                ]
                ends_clean = k == len(run) - 1 and bool(nxt) and not _DATE_SEP_RE.search(tail)
                starts_clean = k == 0 and bool(prev) and not _DATE_SEP_RE.search(gap)
                if ends_clean and not starts_clean:
                    out[m[2]] = nxt
                elif starts_clean and not ends_clean:
                    out[m[2]] = prev
                elif starts_clean:
                    out[m[2]] = prev + nxt
                elif not _COMPARED_RE.search(gap) and not _COMPARED_RE.search(
                    _CLAUSE_SEP_RE.split(tail, maxsplit=1)[0]
                ):
                    out[m[2]] = prev or nxt
    return out


def _may_be_same_period(a: DateMention, b: DateMention) -> bool:
    """Whether two dates can mean one period, as far as both say: "FY2024" and "December 31, 2024", never two years."""

    def quarter(d: DateMention) -> int | None:
        return d.quarter or ((d.month + 2) // 3 if d.month else None)

    def half(d: DateMention) -> int | None:
        q = quarter(d)
        return d.half or ((q + 1) // 2 if q else None)

    if a.either_order or b.either_order:
        return a.year is None or b.year is None or a.year == b.year
    pairs = (
        (a.year, b.year),
        (half(a), half(b)),
        (quarter(a), quarter(b)),
        (a.month, b.month),
        (a.day, b.day),
    )
    return all(x is None or y is None or x == y for x, y in pairs)


def _sentence_dates(p: ReadySource, hit: Figure) -> tuple[tuple[DateMention, ...], int]:
    """The dates the source's own sentence gives ``hit`` for, and where that sentence starts."""
    text = p.source.text
    lo = text.rfind("\n", 0, hit.start) + 1
    hi = text.find("\n", hit.end)
    hi = len(text) if hi < 0 else hi
    lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, lo, hit.start)), default=lo)
    stop = _SENT_STOP_RE.search(text, hit.end, hi)
    hi = stop.end() if stop else hi
    figs = p.other_figs[bisect_left(p.other_fig_starts, lo) : bisect_left(p.other_fig_starts, hi)]
    dates = p.dates[bisect_left(p.other_date_starts, lo) : bisect_left(p.other_date_starts, hi)]
    if not dates or (hit.start, hit.end) not in figs:
        return (), lo
    spans = [(a - lo, b - lo) for a, b in figs]
    bound = _bind_dates(text[lo:hi], spans, [(d, (d.start - lo, d.end - lo)) for d in dates])
    return bound[figs.index((hit.start, hit.end))], lo


def _in_table(p: ReadySource, hit: Figure) -> TableRowContext | None:
    return p.tables.cell_context(hit.start, hit.end) if p.tables is not None else None


def _same_period(subj: _ClaimSubject, p: ReadySource, hit: Figure, info: _HitSubject) -> bool:
    """Whether the source gives its figure for the period the claim gives its own, when both name one. A date found
    elsewhere in the sentence or the row belongs to another figure."""
    if not subj.bound_dates:
        return True
    theirs = (info.col_dates or info.hit_dates) if _in_table(p, hit) else _sentence_dates(p, hit)[0]
    return not theirs or any(_may_be_same_period(a, b) for a in subj.bound_dates for b in theirs)


def _part_of_the_year(
    subj: _ClaimSubject, p: ReadySource, hit: Figure, info: _HitSubject, *, deadline: float | None = None
) -> bool:
    """Whether the claim gives its figure for a year and the source only for a part of it: a quarter, a half, a month, the
    year so far. "Q2 2027" is in 2027, but the revenue of one is not the revenue of the other."""
    if (
        not subj.bound_dates
        or any(_date_granularity(d) != "year" for d in subj.bound_dates)
        or _text_has_non_annual_period(subj.near)
    ):
        return False
    cell = _in_table(p, hit)
    if cell is not None:
        col = (
            cell.columns[cell.col_index]
            if cell.col_index is not None and cell.col_index < len(cell.columns)
            else ""
        )
        above = (
            ()
            if _FULL_YEAR_POS_RE.search(col)
            else p.table_block_info(hit.start, cell.row_label, deadline=deadline)[3]
        )
        return any(
            _text_has_non_annual_period(x, is_scope_header=True) for x in (col, cell.row_label) if x
        ) or any(
            _INLINE_SUBANNUAL_WORD_RE.search(x)
            or (_DURATION_UNIT_RE.search(x) and _text_has_non_annual_period(x))
            for x in above
        )
    theirs, lo = _sentence_dates(p, hit)
    text = p.source.text
    said = info.near
    if not any(
        e <= hit.start
        for _, e in p.other_figs[
            bisect_left(p.other_fig_starts, lo) : bisect_left(p.other_fig_starts, hit.start)
        ]
    ):
        said = f"{text[lo : hit.start]} {said}"
    whole_year = any(_date_granularity(d) == "year" for d in theirs)
    for d in theirs:
        if d.raw not in said:
            said = f"{said} {text[max(lo, d.start - 30) : d.end]}"
    if whole_year:
        for d in dates_in(said):
            if d.day is not None:
                said = said.replace(d.raw, " ")
    return _text_has_non_annual_period(said)
