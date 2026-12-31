from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from decimal import Decimal
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.calculator_identities import CalculatorIdentity
from session_svc.claims.claim_subject import _strip_cited_refs, _trailing_gap_after_pos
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
from session_svc.claims.inline_math.expressions import (
    _INLINE_BEFORE_PAREN_RE,
    _INLINE_BINOP_RE,
    _INLINE_EQ_AFTER_RE,
    _INLINE_EQ_BEFORE_RE,
)
from session_svc.claims.inline_math.metric_match import _strategy_a_metric_compatible
from session_svc.claims.inline_math.metrics import _metric_signature
from session_svc.claims.inline_math.vocabulary import _INLINE_DOWN, _INLINE_UP
from session_svc.claims.periods.comparing import (
    _are_consecutive_periods,
    _date_granularity,
    _date_interval,
    _same_date,
    _source_date_matches_claim,
)
from session_svc.claims.periods.patterns import _INLINE_PP_RE
from session_svc.claims.ready_source.hit_ref import _HitRef
from session_svc.claims.rounding import _equals, _show
from session_svc.claims.subjects.names import names_in, owners_in
from session_svc.claims.vocabulary import Claim


def _find_explicit_expressions(
    text, matched_pos: list[tuple[int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]]
) -> list[
    tuple[
        int,
        int,
        Figure,
        _ClaimSubject,
        EvidenceRef,
        _HitMeta,
        str,
        Figure,
        _ClaimSubject,
        EvidenceRef,
        _HitMeta,
    ]
]:
    explicit_exprs: list[
        tuple[
            int,
            int,
            Figure,
            _ClaimSubject,
            EvidenceRef,
            _HitMeta,
            str,
            Figure,
            _ClaimSubject,
            EvidenceRef,
            _HitMeta,
        ]
    ] = []
    for i in range(len(matched_pos) - 1):
        s1, e1, f1, subj1, r1, m1 = matched_pos[i]
        s2, e2, f2, subj2, r2, m2 = matched_pos[i + 1]
        between = text[e1:s2]
        m = _INLINE_BINOP_RE.match(between)
        if m:
            raw_op = m[1]
            op = "-" if raw_op == "−" else ("*" if raw_op == "×" else raw_op)
            if f1.currency and f2.currency and f1.currency != f2.currency:
                continue
            if op in ("+", "-") and (f1.kind != f2.kind or (f1.currency or "") != (f2.currency or "")):
                continue
            explicit_exprs.append((s1, e2, f1, subj1, r1, m1, op, f2, subj2, r2, m2))
    return explicit_exprs


def _prove_stated_result(
    claim: Claim,
    identities: Sequence[CalculatorIdentity],
    text,
    subj,
    all_fig_spans,
    explicit_exprs: list[
        tuple[
            int,
            int,
            Figure,
            _ClaimSubject,
            EvidenceRef,
            _HitMeta,
            str,
            Figure,
            _ClaimSubject,
            EvidenceRef,
            _HitMeta,
        ]
    ],
    used_calc_labels: set[int],
    target,
    t_start,
    t_end,
    target_names,
    prev_matched,
) -> dict[str, Any] | None:
    from session_svc.claims.arithmetic import BadFormula, evaluate

    proved: dict[str, Any] | None = None

    if t_start >= 0:
        calc_known_toks = (
            frozenset().union(
                *(frozenset().union(*i.target_tokens, *i.lhs_tokens, *i.rhs_tokens) for i in identities)
            )
            if identities
            else frozenset()
        )
        for expr_s, expr_e, f1, subj1, r1, m1, op, f2, subj2, r2, m2 in explicit_exprs:
            n1 = (names_in(subj1.near) | owners_in(subj1.near)) - calc_known_toks
            n2 = (names_in(subj2.near) | owners_in(subj2.near)) - calc_known_toks
            if n1 and n2 and n1 != n2:
                continue
            allowed_names = n1 | n2 | (claim.about - calc_known_toks)
            tn_clean = target_names - calc_known_toks
            if tn_clean and allowed_names and not tn_clean <= allowed_names:
                continue
            adjacent = False
            expr_close_end = expr_e
            if t_end <= expr_s:
                gap = text[t_end:expr_s]
                after_rest = text[expr_e:]
                if _INLINE_BEFORE_PAREN_RE.match(gap) and after_rest.lstrip().startswith(")"):
                    adjacent = True
                    expr_close_end = expr_e + after_rest.index(")") + 1
                elif _INLINE_EQ_BEFORE_RE.match(gap):
                    adjacent = True
            elif expr_e <= t_start:
                gap = text[expr_e:t_start]
                if _INLINE_EQ_AFTER_RE.match(gap):
                    adjacent = True
            if not adjacent:
                continue
            expr_tgap = (
                _trailing_gap_after_pos(text, expr_close_end, all_fig_spans) if t_end <= expr_s else ""
            )
            ok_a, matched_ident = _strategy_a_metric_compatible(
                op,
                target,
                subj,
                f1,
                subj1,
                m1,
                f2,
                subj2,
                m2,
                identities=identities,
                prev_matched_subj=prev_matched[3] if prev_matched is not None else None,
                claim_text=text,
                pair_end=prev_matched[1] if prev_matched is not None else -1,
                target_start=t_start,
                expr_trailing_gap=expr_tgap,
            )
            if not ok_a:
                continue
            expr = f"a {op} b"
            val_a, val_b = f1.value, f2.value
            eval_f1, eval_f2 = f1, f2
            scaled_pct = False
            if op in ("*", "/"):
                if f1.kind == "percent":
                    val_a = f1.value / Decimal(100)
                    eval_f1 = replace(
                        f1, value=val_a, kind="amount", has_unit=False, step=f1.step / Decimal(100)
                    )
                    scaled_pct = True
                elif f1.kind == "bps":
                    val_a = f1.value / Decimal(10_000)
                    eval_f1 = replace(
                        f1, value=val_a, kind="amount", has_unit=False, step=f1.step / Decimal(10_000)
                    )
                    scaled_pct = True
                if f2.kind == "percent":
                    val_b = f2.value / Decimal(100)
                    eval_f2 = replace(
                        f2, value=val_b, kind="amount", has_unit=False, step=f2.step / Decimal(100)
                    )
                    scaled_pct = True
                elif f2.kind == "bps":
                    val_b = f2.value / Decimal(10_000)
                    eval_f2 = replace(
                        f2, value=val_b, kind="amount", has_unit=False, step=f2.step / Decimal(10_000)
                    )
                    scaled_pct = True
            in_map = {"a": eval_f1, "b": eval_f2}
            try:
                val = evaluate(expr, {"a": val_a, "b": val_b})
            except BadFormula:
                continue
            if _equals(target, val, in_map, expr, [r1.quote, r2.quote], percent_inputs_scaled=scaled_pct):
                proved = {
                    "figure": target.raw,
                    "expression": expr,
                    "inputs": [
                        {"name": "a", "value": f1.raw[:60], "evidence": r1.model_dump(exclude_none=True)},
                        {"name": "b", "value": f2.raw[:60], "evidence": r2.model_dump(exclude_none=True)},
                    ],
                    "result": _show(val),
                }
                if matched_ident is not None:
                    proved["calculator"] = matched_ident.calc_id
                    if matched_ident.calc_db_id:
                        proved["calculator_id"] = matched_ident.calc_db_id
                    used_calc_labels.update(matched_ident.label_ids)
                break
    return proved


def _group_operands_by_subject(
    matched_pos: list[tuple[int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]],
    groups: dict[
        tuple[frozenset[str], frozenset[str], str, str, str],
        list[tuple[tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]],
    ],
) -> None:
    for s_i, e_i, fig_i, subj_i, ref_i, meta_i in matched_pos:
        if len(subj_i.own_dates) != 1 or _has_forecast_annualize_or_bound(subj_i):
            continue
        d_i = subj_i.own_dates[0]
        if not _source_date_matches_claim(meta_i, d_i):
            continue
        gran_i = _date_granularity(d_i)
        iv_i = _date_interval(d_i)
        if gran_i is None or iv_i is None:
            continue
        sig_i = _metric_signature(subj_i, fig_i, is_target=False)
        if not sig_i:
            continue
        ent_i = frozenset(names_in(subj_i.near, sure=True) | owners_in(subj_i.near))
        groups.setdefault((sig_i, ent_i, fig_i.kind, fig_i.currency or "", gran_i), []).append(
            (iv_i[0], s_i, e_i, fig_i, subj_i, ref_i, meta_i)
        )


def _choose_expression(
    target,
    proved: dict[str, Any] | None,
    explicit_sign,
    want_up,
    want_down,
    fa,
    ra,
    fb,
    rb,
    candidates: list[str],
) -> dict[str, Any] | None:
    from session_svc.claims.arithmetic import BadFormula, evaluate

    for expr in candidates:
        try:
            val = evaluate(expr, {"a": fa.value, "b": fb.value})
        except BadFormula:
            continue
        if want_up:
            if val <= 0 or explicit_sign < 0:
                continue
            ok = _equals(target, val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
        elif want_down:
            if val >= 0 or explicit_sign > 0:
                continue
            if explicit_sign == 0:
                if target.value <= 0:
                    continue
                ok = _equals(target, -val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
            else:
                ok = _equals(target, val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
        else:
            if explicit_sign == 0 or (explicit_sign > 0 and val <= 0) or (explicit_sign < 0 and val >= 0):
                continue
            ok = _equals(target, val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
        if ok:
            proved = {
                "figure": target.raw,
                "expression": expr,
                "inputs": [
                    {
                        "name": "a",
                        "value": fa.raw[:60],
                        "evidence": ra.model_dump(exclude_none=True),
                    },
                    {
                        "name": "b",
                        "value": fb.raw[:60],
                        "evidence": rb.model_dump(exclude_none=True),
                    },
                ],
                "result": _show(val),
            }
            break
    return proved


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
