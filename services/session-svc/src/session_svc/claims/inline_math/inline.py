from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.calculator_identities import CalculatorIdentity
from session_svc.claims.claim_subject import _strip_cited_refs
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.locating import _materialize_hit_meta
from session_svc.claims.hits.positions import _ClaimSubject, _HitMeta
from session_svc.claims.inline_math.base_values import (
    _has_level_cue_before_target,
    _measured_against_other,
    _target_date_is_base_ref,
)
from session_svc.claims.inline_math.cadence import (
    _cadence_matches,
    _chronological_order,
    _gap_clean_for_trailing_delta,
    _has_forecast_annualize_or_bound,
)
from session_svc.claims.inline_math.compatible_sources import _source_hits_compatible
from session_svc.claims.inline_math.explicit_expressions import (
    _find_explicit_expressions,
    _prove_stated_result,
)
from session_svc.claims.inline_math.metrics import _metric_signature
from session_svc.claims.inline_math.operand_choice import _choose_expression, _group_operands_by_subject
from session_svc.claims.inline_math.vocabulary import _INLINE_DOWN, _INLINE_UP
from session_svc.claims.periods.comparing import _are_consecutive_periods, _same_date
from session_svc.claims.periods.patterns import _INLINE_PP_RE
from session_svc.claims.ready_source.hit_ref import _HitRef
from session_svc.claims.subjects.names import names_in, owners_in
from session_svc.claims.vocabulary import Claim


def _try_inline_arithmetic(
    claim: Claim,
    matched_figs: Sequence[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]],
    unmatched_figs: Sequence[tuple[Figure, _ClaimSubject]],
    *,
    identities: Sequence[CalculatorIdentity] = (),
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], tuple[int, ...]] | None:
    """Deterministically prove 1-2 derived figures in a claim from already-verified figures in the same claim."""

    if len(matched_figs) < 2 or not unmatched_figs:
        return None

    text = _strip_cited_refs(claim.text, claim.cited)
    matched_pos: list[tuple[int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]] = []
    for fig, subj, ref, hit_ref in matched_figs:
        s, e = subj.claim_span
        if s >= 0 and e > s:
            matched_pos.append((s, e, fig, subj, ref, _materialize_hit_meta(hit_ref, deadline=deadline)))
    matched_pos.sort(key=lambda item: item[0])
    all_fig_spans = sorted(
        [(s, e) for s, e, *_ in matched_pos]
        + [subj.claim_span for _, subj in unmatched_figs if subj.claim_span[0] >= 0]
    )

    explicit_exprs = _find_explicit_expressions(text, matched_pos)

    calcs: list[dict[str, Any]] = []
    used_calc_labels: set[int] = set()
    for target, subj in unmatched_figs:
        t_start, t_end = subj.claim_span
        target_names = names_in(subj.near) | owners_in(subj.near)
        prev_matched = max(
            (mp for mp in matched_pos if t_start >= 0 and mp[1] <= t_start),
            key=lambda mp: mp[1],
            default=None,
        )
        proved = _prove_stated_result(
            claim,
            identities,
            text,
            subj,
            all_fig_spans,
            explicit_exprs,
            used_calc_labels,
            target,
            t_start,
            t_end,
            target_names,
            prev_matched,
        )

        if (
            proved is None
            and not _has_forecast_annualize_or_bound(subj)
            and not _has_level_cue_before_target(subj, target)
            and not _measured_against_other(text, t_start, t_end)
        ):
            raw_clean = target.raw.lstrip()
            has_leading_plus = raw_clean.startswith("+") or (t_start > 0 and text[t_start - 1] == "+")
            explicit_sign = 1 if has_leading_plus else (-1 if raw_clean.startswith(("-", "−", "(")) else 0)
            want_up = bool(subj.close_mine & _INLINE_UP) and not bool(subj.close_mine & _INLINE_DOWN)
            want_down = bool(subj.close_mine & _INLINE_DOWN) and not bool(subj.close_mine & _INLINE_UP)
            has_change_cue = explicit_sign != 0 or want_up or want_down
            if has_change_cue and not (
                bool(subj.close_mine & _INLINE_UP) and bool(subj.close_mine & _INLINE_DOWN)
            ):
                groups: dict[
                    tuple[frozenset[str], frozenset[str], str, str, str],
                    list[tuple[tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]],
                ] = {}
                _group_operands_by_subject(matched_pos, groups)

                for (sig_g, ent_g, kind_g, _cur_g, _gran_g), items in groups.items():
                    if len(items) < 2:
                        continue
                    if target_names:
                        if ent_g and target_names != ent_g:
                            continue
                        if not ent_g and claim.about and not target_names <= claim.about:
                            continue
                    sigt = _metric_signature(
                        subj, target, is_target=True, allow_pp_words=(kind_g == "percent")
                    )
                    if sigt:
                        if sigt != sig_g:
                            continue
                    else:
                        last_e = max(it[2] for it in items)
                        if t_start >= 0 and ";" in text[min(last_e, t_start) : max(last_e, t_start)]:
                            continue
                    items.sort(key=lambda it: it[0])
                    pair_items: (
                        tuple[
                            tuple[
                                tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta
                            ],
                            tuple[
                                tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta
                            ],
                        ]
                        | None
                    ) = None
                    if subj.own_dates:
                        if len(subj.own_dates) != 1:
                            continue
                        t_date = subj.own_dates[0]
                        if _target_date_is_base_ref(subj, t_date):
                            continue
                        later_idx = next(
                            (k for k, it in enumerate(items) if _same_date(it[4].own_dates[0], t_date)),
                            None,
                        )
                        if later_idx is None or later_idx == 0:
                            continue
                        e_it, l_it = items[later_idx - 1], items[later_idx]
                        if not _are_consecutive_periods(e_it[4].own_dates[0], l_it[4].own_dates[0]):
                            continue
                        pair_items = (e_it, l_it)
                    else:
                        if len(items) != 2:
                            continue
                        e_it, l_it = items[0], items[1]
                        if _chronological_order(e_it[4], l_it[4]) != -1:
                            continue
                        pair_items = (e_it, l_it)

                    if not _source_hits_compatible(
                        pair_items[0][6],
                        pair_items[1][6],
                        same_metric=True,
                        claim_allow1=sig_g,
                        claim_allow2=sig_g,
                    ):
                        continue
                    if not sigt:
                        if prev_matched is None or prev_matched[0] not in (
                            pair_items[0][1],
                            pair_items[1][1],
                        ):
                            continue
                        pair_last_end = max(pair_items[0][2], pair_items[1][2])
                        if t_start < 0 or not _gap_clean_for_trailing_delta(
                            text,
                            pair_last_end,
                            t_start,
                            sig_g,
                            allow_pp_words=(kind_g == "percent"),
                        ):
                            continue
                    fa, earlier_subj, ra = pair_items[0][3], pair_items[0][4], pair_items[0][5]
                    fb, later_subj, rb = pair_items[1][3], pair_items[1][4], pair_items[1][5]
                    if not _cadence_matches(subj, earlier_subj.own_dates[0], later_subj.own_dates[0]):
                        continue
                    candidates: list[str] = []
                    if fa.kind == "percent":
                        if target.kind == "percent" and _INLINE_PP_RE.search(subj.near):
                            candidates.append("b - a")
                        elif target.kind == "bps":
                            candidates.append("(b - a) * 10000")
                    else:
                        if target.kind == "bps" or _INLINE_PP_RE.search(subj.near):
                            continue
                        if target.kind == fa.kind and (target.currency or "") == (fa.currency or ""):
                            candidates.append("b - a")
                        if target.kind == "percent" and not target.currency and fa.value > 0:
                            candidates.append("(b - a) / a")
                    proved = _choose_expression(
                        target, proved, explicit_sign, want_up, want_down, fa, ra, fb, rb, candidates
                    )
                    if proved is not None:
                        break

        if proved is None:
            return None
        calcs.append(proved)
    return calcs, tuple(sorted(used_calc_labels))
