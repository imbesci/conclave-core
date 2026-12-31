from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from decimal import Decimal
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.calculator_identities import CalculatorIdentity
from session_svc.claims.claim_subject import _trailing_gap_after_pos
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _ClaimSubject, _HitMeta
from session_svc.claims.inline_math.expressions import (
    _INLINE_BEFORE_PAREN_RE,
    _INLINE_BINOP_RE,
    _INLINE_EQ_AFTER_RE,
    _INLINE_EQ_BEFORE_RE,
)
from session_svc.claims.inline_math.metric_match import _strategy_a_metric_compatible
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
