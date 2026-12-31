from __future__ import annotations

from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _ClaimSubject, _HitMeta
from session_svc.claims.inline_math.cadence import _has_forecast_annualize_or_bound
from session_svc.claims.inline_math.metrics import _metric_signature
from session_svc.claims.periods.comparing import _date_granularity, _date_interval, _source_date_matches_claim
from session_svc.claims.rounding import _equals, _show
from session_svc.claims.subjects.names import names_in, owners_in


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
