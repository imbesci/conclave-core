from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import replace

from conclave_contracts import EvidenceRef

from session_svc.claims.bounds import _bounds_said, _range_ends
from session_svc.claims.calculator_identities import CalculatorIdentity
from session_svc.claims.claim_dates import _COMPARED_RE, _bind_dates
from session_svc.claims.claim_subject import (
    _bare_arith_operand_indices,
    _claim_subject,
    _locate_claim_parts,
    _strip_cited_refs,
)
from session_svc.claims.evidence.dates import DateMention, dates_in, matching_dates
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.excerpts import dedupe
from session_svc.claims.hits.finding import _find_date, _find_figure, _find_quote, _mixes_sheets
from session_svc.claims.hits.names import _names
from session_svc.claims.hits.positions import _ClaimSubject
from session_svc.claims.inline_math.inline import _try_inline_arithmetic
from session_svc.claims.ready_source.hit_ref import _HitRef
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.vocabulary import Claim, Finding


def _try_calculated_figures(
    claim: Claim,
    identities: Sequence[CalculatorIdentity],
    deadline: float | None,
    found: list[EvidenceRef],
    matched_figs: list[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]],
    unmatched_figs: list[tuple[Figure, _ClaimSubject]],
) -> Finding | None:
    if not unmatched_figs:
        if not found:
            return None
        by_code = any(f.server == "sandbox" for f in found)
        return Finding(
            "calculated" if by_code else "supported",
            "rule",
            dedupe(found),
            note="Worked out by the agent's code from the files it loaded." if by_code else "",
        )
    calc_res = _try_inline_arithmetic(
        claim, matched_figs, unmatched_figs, identities=identities, deadline=deadline
    )
    if calc_res is not None:
        calcs, calc_labels = calc_res
        return Finding(
            "calculated",
            "rule",
            dedupe(found),
            calcs,
            note="Derived directly from verified figures in the cited sources.",
            extra_label_ids=calc_labels,
        )
    return None


def _try_passages(
    claim: Claim,
    identities: Sequence[CalculatorIdentity],
    deadline: float | None,
    about,
    bare_expr_idxs,
    date_subjects,
    fig_spans,
    fig_subjects,
    periods,
    passages: Sequence[ReadySource],
) -> Finding | None:
    if deadline is not None and time.monotonic() >= deadline:
        return None
    if periods and not all(any(matching_dates(d, p.candidate_dates(d)) for p in passages) for d in periods):
        return None
    found: list[EvidenceRef] = []
    matched_figs: list[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]] = []
    unmatched_figs: list[tuple[Figure, _ClaimSubject]] = []
    col_dates: list[tuple[DateMention, EvidenceRef]] = []
    total_figs = len(fig_subjects)
    can_inline_math = total_figs >= 3
    deferred_bare: list[tuple[int, Figure, _ClaimSubject | None]] = []
    for idx, (fig, subj) in enumerate(fig_subjects):
        if idx in bare_expr_idxs and can_inline_math:
            deferred_bare.append((idx, fig, subj))
            continue
        assert subj is not None
        ref, hit_col_dates, hit_ref = _find_figure(fig, subj, passages, about=about, deadline=deadline)
        if ref is None:
            if not can_inline_math:
                return None
            unmatched_figs.append((fig, subj))
            remaining = total_figs - idx - 1
            if len(unmatched_figs) > 2 or (len(matched_figs) + remaining) < 2:
                return None
        else:
            found.append(ref)
            matched_figs.append((fig, subj, ref, hit_ref))
            if hit_col_dates:
                col_dates.extend((d, ref) for d in hit_col_dates)
    non_echo_matched = list(matched_figs)
    for idx, fig, subj in deferred_bare:
        sp = fig_spans[idx]
        exact_cands = [
            m
            for m in non_echo_matched
            if m[0].raw == fig.raw and m[0].kind == fig.kind and (m[0].currency or "") == (fig.currency or "")
        ]
        if not exact_cands:
            exact_cands = [
                m
                for m in non_echo_matched
                if m[0].value == fig.value
                and m[0].kind == fig.kind
                and (m[0].currency or "") == (fig.currency or "")
            ]
        if len(exact_cands) == 1:
            _ef, e_subj, e_ref, e_href = exact_cands[0]
            bound_subj = replace(e_subj, claim_span=sp)
            found.append(e_ref)
            matched_figs.append((fig, bound_subj, e_ref, e_href))
            continue
        if subj is None:
            return None
        ref, hit_col_dates, hit_ref = _find_figure(fig, subj, passages, about=about, deadline=deadline)
        if ref is None:
            return None
        found.append(ref)
        matched_figs.append((fig, subj, ref, hit_ref))
        if hit_col_dates:
            col_dates.extend((d, ref) for d in hit_col_dates)
    if len(unmatched_figs) > 2 or (unmatched_figs and len(matched_figs) < 2):
        return None
    for d, dsubj in date_subjects:
        col_ref = next((r for cd, r in col_dates if matching_dates(d, [cd])), None)
        if col_ref is not None:
            found.append(col_ref)
            continue
        ref = _find_date(d, dsubj, passages, about=about, deadline=deadline) if dsubj is not None else None
        if ref is None:
            return None
        found.append(ref)
    for q in claim.quotes:
        ref = _find_quote(q, passages, deadline=deadline)
        if ref is None:
            return None
        found.append(ref)
    if _mixes_sheets(matched_figs, passages, about=about, deadline=deadline):
        return None
    return _try_calculated_figures(claim, identities, deadline, found, matched_figs, unmatched_figs)


def _check_figures_and_dates(
    claim: Claim,
    identities: Sequence[CalculatorIdentity],
    deadline: float | None,
    about,
    docs: dict[str, list[ReadySource]],
    periods,
    clean_claim_text,
    fig_spans,
) -> Finding | None:
    date_spans = (
        _locate_claim_parts(clean_claim_text, claim.dates)
        if claim.kind != "cell"
        else [(-1, -1)] * len(claim.dates)
    )
    bare_expr_idxs = (
        _bare_arith_operand_indices(clean_claim_text, fig_spans) if claim.kind != "cell" else frozenset()
    )
    fig_subjects = [
        (fig, _claim_subject(claim, fig, span=sp, all_spans=fig_spans, clean_text=clean_claim_text))
        for fig, sp in zip(claim.figures, fig_spans, strict=True)
    ]
    if any(subj is None and idx not in bare_expr_idxs for idx, (_, subj) in enumerate(fig_subjects)):
        return None
    if claim.kind == "cell":
        bound = [tuple(periods)] * len(fig_subjects)
    else:
        bound = _bind_dates(
            clean_claim_text,
            fig_spans,
            [(d, sp) for d, sp in zip(claim.dates, date_spans, strict=True) if sp[0] >= 0],
        )
    shown_text = claim.text if claim.kind == "cell" else clean_claim_text
    ends = _range_ends(
        shown_text, _locate_claim_parts(shown_text, claim.figures), [f.kind for f in claim.figures]
    )
    fig_subjects = [
        (
            fig,
            subj
            and replace(
                subj,
                bound_dates=b,
                range_end=e,
                bounds=_bounds_said(f"{subj.near} {shown_text if claim.kind == 'cell' else ''}"),
                compared=bool(_COMPARED_RE.search(shown_text[: max(0, sp[0])])),
            ),
        )
        for (fig, subj), b, e, sp in zip(fig_subjects, bound, ends, fig_spans, strict=True)
    ]
    date_subjects = [
        (d, _claim_subject(claim, d, span=sp, all_spans=date_spans, clean_text=clean_claim_text))
        for d, sp in zip(claim.dates, date_spans, strict=True)
    ]

    for passages in docs.values():
        res = _try_passages(
            claim,
            identities,
            deadline,
            about,
            bare_expr_idxs,
            date_subjects,
            fig_spans,
            fig_subjects,
            periods,
            passages,
        )
        if res is not None:
            return res

    if len(claim.cited) >= 2:
        cited_docs = {
            doc_key: ps
            for doc_key, ps in docs.items()
            if any(_names(p.source, c) for p in ps for c in claim.cited)
        }
        if len(cited_docs) >= 2:
            combined = [p for ps in cited_docs.values() for p in ps]
            res = _try_passages(
                claim,
                identities,
                deadline,
                about,
                bare_expr_idxs,
                date_subjects,
                fig_spans,
                fig_subjects,
                periods,
                combined,
            )
            if res is not None:
                return res
    return None


def check_by_rule(
    claim: Claim,
    sources: Sequence[ReadySource],
    *,
    identities: Sequence[CalculatorIdentity] = (),
    deadline: float | None = None,
) -> Finding | None:
    """``supported`` or ``calculated`` when one document the run read (or multiple documents explicitly cited in
    ``claim.cited``) has every figure, date and quote of the claim, each in a passage about the same thing, or
    when a derived figure follows by deterministic inline arithmetic from already-verified figures in the same
    claim. ``None`` when that isn't certain, and an agent should look."""
    if claim.kind in ("statement", "rest", "file") or not claim.parts:
        return None
    if deadline is not None and time.monotonic() >= deadline:
        return None
    usable: list[ReadySource] = []
    for s in sources:
        s.ensure_indexed()
        if s.primary:
            usable.append(s)
    if claim.cited:
        named = [s for s in usable if any(_names(s.source, c) for c in claim.cited)]
        usable = named or usable
    about = claim.about
    if claim.maybe_about:
        known = claim.maybe_about & frozenset().union(*(s.names for s in usable))
        about = known or about
    docs: dict[str, list[ReadySource]] = {}
    for s in usable:
        docs.setdefault(s.source.doc, []).append(s)
    periods = dates_in(claim.context)
    clean_claim_text = _strip_cited_refs(claim.text, claim.cited) if claim.kind != "cell" else ""
    fig_spans = (
        _locate_claim_parts(clean_claim_text, claim.figures)
        if claim.kind != "cell"
        else [(-1, -1)] * len(claim.figures)
    )
    return _check_figures_and_dates(
        claim, identities, deadline, about, docs, periods, clean_claim_text, fig_spans
    )
