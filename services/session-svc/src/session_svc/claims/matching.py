from __future__ import annotations

import re
from bisect import bisect_left

from session_svc.claims.clauses import _SENT_BREAK_RE, _SENT_STOP_RE
from session_svc.claims.evidence.dates import DateMention
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _ClaimSubject, _HitSubject
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.sheets.columns import _sheet_adds
from session_svc.claims.subjects.metrics import same_metric
from session_svc.claims.subjects.names import names_in, owners_in, words_of
from session_svc.claims.subjects.same_name import beside, same_name
from session_svc.claims.subjects.standing import told_after


def _same_thing(
    subj: _ClaimSubject, about: frozenset[str], p: ReadySource, hit: Figure | DateMention, info: _HitSubject
) -> bool:
    """The same company, metric and standing. Runs only on a hit that passed the cheaper tests."""
    sheet_adds = _sheet_adds(subj, p, hit, info, about)
    if sheet_adds is None:
        return False
    text = p.source.text
    in_table = p.tables is not None and p.tables.cell_context(hit.start, hit.end) is not None
    lo = text.rfind("\n", 0, hit.start) + 1
    hi = text.find("\n", hit.end)
    hi = len(text) if hi < 0 else hi
    more = ""
    if not in_table:
        lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, lo, hit.start)), default=lo)
        stop = _SENT_STOP_RE.search(text, hit.end, hi)
        hi = stop.end() if stop else hi
        spans, starts = (
            (p.other_figs, p.other_fig_starts) if subj.is_figure else (p.other_dates, p.other_date_starts)
        )
        inside = [
            x
            for x in spans[bisect_left(starts, lo) : bisect_left(starts, hi)]
            if x[1] <= hit.start or x[0] >= hit.end
        ]
        other_spans, other_starts = (
            (p.other_dates, p.other_date_starts) if subj.is_figure else (p.other_figs, p.other_fig_starts)
        )
        also = [
            x
            for x in other_spans[bisect_left(other_starts, lo) : bisect_left(other_starts, hi)]
            if x[1] <= hit.start or x[0] >= hit.end
        ]
        more = text[lo : inside[0][0]] if inside and inside[0][0] < hit.start else text[lo : hit.end]
        next_one = min((s for s, _ in (*inside, *also) if s >= hit.end), default=hi)
        if not inside:
            more = text[lo:hi]
        after = text[hit.end : next_one]
        ended = [e for _, e in inside if e <= hit.start]
        own = re.split(
            r"[,;|]|\b(?:against|versus|vs\.?)\b",
            text[max(ended) if ended else lo : hit.start],
            flags=re.IGNORECASE,
        )[-1]
        told = (
            "" if text[hit.start : hit.end].endswith(")") else told_after(after, more_figures=next_one < hi)
        )
    else:
        after = told = ""
        own = info.near
    mine = subj.near
    if not same_name(
        mine,
        info.near,
        about=about,
        source=text,
        title=p.source.title,
        at=lo if in_table else hit.start,
        after=after,
        in_table=in_table,
    ):
        return False
    earlier = text[max(0, lo - 400) : lo].rstrip()
    earlier = earlier[max((m.end() for m in _SENT_BREAK_RE.finditer(earlier)), default=0) :]
    if whom := names_in(mine) | about | owners_in(mine):
        known = whom | (beside(f"{more}\n{info.near}", whom) & words_of(p.source.title))
    else:
        title_words = words_of(p.source.title)
        known = beside(f"{more}\n{info.near}", names_in(f"{more}\n{info.near}", sure=True)) | (
            names_in(f"{more}\n{info.near}") & title_words
        )
    return same_metric(
        mine,
        info.near,
        more=f"{more} {sheet_adds}" if sheet_adds else more,
        earlier="" if in_table else earlier,
        before=text[lo : hit.start],
        after=text[hit.end : hi],
        own=own,
        told=told,
        ignore=names_in(mine),
        known=known,
    )
