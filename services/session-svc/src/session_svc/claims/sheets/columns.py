from __future__ import annotations

import re

from session_svc.claims.evidence.dates import DateMention, dates_in, matching_dates
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _base_sheet_name, _ClaimSubject, _HitSubject
from session_svc.claims.periods.comparing import _text_has_non_annual_period
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.ready_source.tables import _sheet_words
from session_svc.claims.sheets.scope import (
    _ACTUAL_RE,
    _NOT_YET_REAL,
    _SHEET_COMPARED_RE,
    _SHEET_QUALIFIERS,
    _named_for,
    _other_sheet_differs,
    _sheet_scope,
    _sheet_scope_unsaid,
)
from session_svc.claims.subjects.names import names_in


def _sheet_adds(
    subj: _ClaimSubject, p: ReadySource, hit: Figure | DateMention, info: _HitSubject, about: frozenset[str]
) -> str | None:
    """What the name of the sheet adds to a figure on it, as a column header would: "Budget", "Downside case", "Q4".
    ``None`` when the claim doesn't say so too, names another sheet, or leaves open which of two sheets it means."""
    sheet = _base_sheet_name(p.source.sheet)
    if not sheet:
        return ""
    quals, part_year, sheet_dates, left = _sheet_scope(sheet)
    if _ACTUAL_RE.search(info.near):
        quals -= _NOT_YET_REAL
    if "peers" in quals and names_in(info.near) & set(_sheet_words(subj.near).split()):
        quals -= {"peers"}
    near = _SHEET_COMPARED_RE.sub(" ", _sheet_words(subj.near))
    opening = (
        _SHEET_COMPARED_RE.sub(" ", _sheet_words(subj.whole[: subj.claim_span[0]]))
        if subj.claim_span[0] > 0
        else ""
    )
    if re.search(r"\d", re.sub(r"\b(?:fy|cy|q|h)? ?(?:19|20)?\d\d?\b", "", opening)):
        opening = ""
    if quals and _ACTUAL_RE.search(subj.near):
        return None
    in_near = True
    for name in quals:
        if name == "case" and quals & {"downside", "upside", "stress", "bear", "bull", "base case"}:
            continue
        rxs = (
            [re.compile(rf"\b{re.escape(w)}\b") for w in _sheet_words(sheet).split()]
            if name == "case"
            else [_SHEET_QUALIFIERS[name]]
        )
        if all(rx.search(near) for rx in rxs):
            continue
        if not all(rx.search(opening) for rx in rxs):
            return None
        in_near = False
    own_dates = (*info.hit_dates, *info.col_dates)
    said_dates = dates_in(subj.near) or dates_in(subj.whole)
    if part_year and not any(d.quarter or d.half or d.month for d in own_dates):
        parts = [(d.half, d.quarter, d.month) for d in sheet_dates if d.half or d.quarter or d.month]
        if parts and not any((d.half, d.quarter, d.month) in parts for d in said_dates):
            return None
        if not parts and not _text_has_non_annual_period(subj.near):
            return None
    if (
        sheet_dates
        and not own_dates
        and said_dates
        and not any(matching_dates(d, sheet_dates) for d in said_dates)
    ):
        return None
    named, joined = _named_for(subj, p)
    if joined or (named and named != {sheet.casefold()}):
        return None
    if left and not named and _sheet_scope_unsaid(left, subj, p, info.near, about):
        return None
    if not named and isinstance(hit, Figure) and _other_sheet_differs(p, hit, sheet):
        return None
    if not quals or not in_near:
        return ""
    return f"{_sheet_words(sheet)} {' '.join(quals)}{' pro-forma' if 'pro-forma' in subj.near.casefold() else ''}"
