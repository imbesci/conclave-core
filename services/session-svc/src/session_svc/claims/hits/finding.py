from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.bounds import _same_looseness
from session_svc.claims.claim_dates import _part_of_the_year, _same_period
from session_svc.claims.claim_subject import _subjects_match
from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok
from session_svc.claims.evidence.dates import DateMention, matching_dates
from session_svc.claims.evidence.figures import Figure, matching_figures
from session_svc.claims.evidence.quotes import match_quote, source_words
from session_svc.claims.excerpts import ref_for, snippet
from session_svc.claims.hits.positions import _base_sheet_name, _ClaimSubject
from session_svc.claims.matching import _same_thing
from session_svc.claims.periods.comparing import _date_granularity, _date_interval
from session_svc.claims.ready_source.hit_ref import _HitRef
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.ready_source.tables import _sheet_words
from session_svc.claims.sheets.scope import _named_for, _sheet_scope, _stands_for_itself


def _find_figure(
    part: Figure,
    subj: _ClaimSubject,
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str] = frozenset(),
    deadline: float | None = None,
) -> tuple[EvidenceRef | None, tuple[DateMention, ...], _HitRef]:
    if "about" not in subj.bounds:
        part = replace(part, step=min(part.step, abs(part.value) / 10))
    for src_idx, p in enumerate(passages):
        if deadline is not None and time.monotonic() >= deadline:
            return None, (), _HitRef()
        s = p.source
        cands = p.candidate_figures(part)
        if not cands:
            continue
        hits = matching_figures(part, cands)
        if not hits:
            continue
        if s.server == "sandbox" and not _sandbox_code_provenance_ok(s.code, part, deadline=deadline):
            continue
        for hit in hits:
            hit_info = p.hit_subject(hit, is_figure=True)
            if (
                _subjects_match(subj, hit_info)
                and _same_period(subj, p, hit, hit_info)
                and _same_looseness(subj, p, hit)
                and _stands_for_itself(subj, p, hit)
                and _same_thing(subj, about, p, hit, hit_info)
                and not _part_of_the_year(subj, p, hit, hit_info, deadline=deadline)
            ):
                cell_ctx = p.tables.cell_context(hit.start, hit.end) if p.tables is not None else None
                dates = hit_info.col_dates
                if cell_ctx is not None:
                    dates += hit_info.hit_dates
                elif subj.mine_dates and hit_info.hit_dates:
                    dates += tuple(
                        hd
                        for hd in hit_info.hit_dates
                        if any(matching_dates(md, [hd]) for md in subj.mine_dates)
                    )
                seen_keys: set[tuple[Any, ...]] = set()
                src_dates: list[DateMention] = []
                for sd in (*hit_info.col_dates, *hit_info.hit_dates):
                    dk = (_date_interval(sd), _date_granularity(sd))
                    if dk not in seen_keys:
                        seen_keys.add(dk)
                        src_dates.append(sd)
                return (
                    ref_for(s, snippet(s.text, hit.start, hit.end)),
                    dates,
                    _HitRef(src_idx, p, hit, hit_info, cell_ctx, tuple(src_dates)),
                )
    return None, (), _HitRef()


def _find_date(
    part: DateMention,
    subj: _ClaimSubject,
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str] = frozenset(),
    deadline: float | None = None,
) -> EvidenceRef | None:
    for p in passages:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        s = p.source
        cands = p.candidate_dates(part)
        if not cands:
            continue
        hits = matching_dates(part, cands)
        if not hits:
            continue
        if s.server == "sandbox" and not _sandbox_code_provenance_ok(s.code, None, deadline=deadline):
            continue
        for hit in hits:
            hit_info = p.hit_subject(hit, is_figure=False)
            if _subjects_match(subj, hit_info) and _same_thing(subj, about, p, hit, hit_info):
                return ref_for(s, snippet(s.text, hit.start, hit.end))
    return None


def _find_quote(
    quote: str,
    passages: Sequence[ReadySource],
    *,
    deadline: float | None = None,
) -> EvidenceRef | None:
    for p in passages:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        if match_quote(quote, p.source.text) in ("exact", "close"):
            return ref_for(p.source, source_words(quote, p.source.text))
    return None


def _mixes_sheets(
    matched: Sequence[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]],
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str],
    deadline: float | None,
) -> bool:
    """Whether the figures of one claim come from sheets that don't belong together, such as US and EU, with the claim
    not saying so. Revenue from the P&L and debt from the balance sheet do."""
    by_doc: dict[str, list[tuple[Figure, _ClaimSubject, ReadySource, str, str]]] = {}
    for fig, subj, _, href in matched:
        if href.passage is not None and (sheet := _base_sheet_name(href.passage.source.sheet)):
            row = _sheet_words(href.cell_ctx.row_label) if href.cell_ctx is not None else ""
            by_doc.setdefault(href.passage.source.doc, []).append((fig, subj, href.passage, sheet, row))
    for doc, hits in by_doc.items():
        sheets = {h[3].casefold() for h in hits}
        if len(sheets) < 2 or all(_named_for(subj, p)[0] for _, subj, p, _, _ in hits):
            continue
        rows: dict[str, set[str]] = {}
        for _, _, _, sheet, row in hits:
            rows.setdefault(row, set()).add(sheet.casefold())
        dated = all(_sheet_scope(h[3])[2] for h in hits)
        if not any(_sheet_scope(h[3])[3] for h in hits) and (
            dated or all(len(s) == 1 for s in rows.values())
        ):
            continue
        one_sheet = (
            [p for p in passages if p.source.doc == doc and _base_sheet_name(p.source.sheet).casefold() == s]
            for s in sorted(sheets)
        )
        if not any(
            all(_find_figure(h[0], h[1], ps, about=about, deadline=deadline)[0] for h in hits)
            for ps in one_sheet
        ):
            return True
    return False
