from __future__ import annotations

from collections.abc import Sequence

from session_svc.claims.calculator_identities import CalculatorIdentity, _figure_matches_calc_kind
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _ClaimSubject, _HitMeta
from session_svc.claims.inline_math.base_values import _has_level_cue_before_target
from session_svc.claims.inline_math.cadence import (
    _cadence_matches,
    _chronological_order,
    _gap_clean_for_trailing_delta,
    _has_forecast_annualize_or_bound,
    _has_trailing_qualifier,
)
from session_svc.claims.inline_math.compatible_sources import _source_hits_compatible
from session_svc.claims.inline_math.metrics import _exact_clause_tokens, _metric_signature
from session_svc.claims.inline_math.vocabulary import _INLINE_DOWN, _INLINE_UP
from session_svc.claims.periods.comparing import (
    _same_date,
    _same_period_or_undated,
    _source_date_matches_claim,
)


def _match_identity(
    op: str,
    target: Figure,
    target_subj: _ClaimSubject,
    f1: Figure,
    subj1: _ClaimSubject,
    meta1: _HitMeta,
    f2: Figure,
    subj2: _ClaimSubject,
    meta2: _HitMeta,
    identities: Sequence[CalculatorIdentity],
):
    for ident in identities:
        if ident.op != op:
            continue
        ident_keep = frozenset().union(*ident.target_tokens, *ident.lhs_tokens, *ident.rhs_tokens)
        st = _exact_clause_tokens(
            target_subj, target, extra_figs=(f1, f2), use_own=True, keep_tokens=ident_keep
        )
        if st not in ident.target_tokens:
            continue
        sa = _exact_clause_tokens(subj1, f1, keep_tokens=ident_keep)
        sb = _exact_clause_tokens(subj2, f2, keep_tokens=ident_keep)
        direct = sa in ident.lhs_tokens and sb in ident.rhs_tokens
        swapped = op in ("+", "*") and sa in ident.rhs_tokens and sb in ident.lhs_tokens
        if not (direct or swapped):
            continue
        f_lhs, f_rhs = (f1, f2) if direct else (f2, f1)
        if ident.guard == "rhs_gt_0" and f_rhs.value <= 0:
            continue
        if ident.guard == "rhs_ne_0" and f_rhs.value == 0:
            continue
        allow1 = frozenset().union(*(ident.lhs_tokens if direct else ident.rhs_tokens))
        allow2 = frozenset().union(*(ident.rhs_tokens if direct else ident.lhs_tokens))
        if not (
            _figure_matches_calc_kind(f_lhs, ident.lhs_kind)
            and _figure_matches_calc_kind(f_rhs, ident.rhs_kind)
            and _figure_matches_calc_kind(target, ident.output_kind)
        ):
            continue
        if op in ("+", "-"):
            if f1.kind != f2.kind or target.kind != f1.kind:
                continue
            if (f1.currency or "") != (f2.currency or "") or (target.currency or "") != (f1.currency or ""):
                continue
            if op == "+" and f1.kind != "amount":
                continue
        elif op == "/":
            if f1.kind == "amount" and f2.kind == "amount" and (f1.currency or "") != (f2.currency or ""):
                continue
        elif op == "*":
            if f1.currency and f2.currency and f1.currency != f2.currency:
                continue
            expected_cur = f1.currency or f2.currency
            if expected_cur and target.currency and target.currency != expected_cur:
                continue
        if not _same_period_or_undated(
            subj1, meta1, subj2, meta2, target_subj, require_annual_if_dated=ident.require_annual
        ):
            continue
        if _source_hits_compatible(meta1, meta2, same_metric=False, claim_allow1=allow1, claim_allow2=allow2):
            return True, ident


def _matches_wanted_direction(
    target: Figure, f1: Figure, f2: Figure, want_up, want_down, order
) -> tuple[bool, CalculatorIdentity | None]:
    chrono_delta = (f2.value - f1.value) if order < 0 else (f1.value - f2.value)
    raw_clean = target.raw.lstrip()
    explicit_sign = 1 if raw_clean.startswith("+") else (-1 if raw_clean.startswith(("-", "−", "(")) else 0)
    if want_up:
        return (chrono_delta > 0 and explicit_sign >= 0), None
    if want_down:
        return (chrono_delta < 0 and explicit_sign <= 0), None
    if explicit_sign > 0 and chrono_delta <= 0:
        return False, None
    if explicit_sign < 0 and chrono_delta >= 0:
        return False, None
    eval_delta = f1.value - f2.value
    return (not ((eval_delta > 0 and chrono_delta < 0) or (eval_delta < 0 and chrono_delta > 0))), None


def _strategy_a_metric_compatible(
    op: str,
    target: Figure,
    target_subj: _ClaimSubject,
    f1: Figure,
    subj1: _ClaimSubject,
    meta1: _HitMeta,
    f2: Figure,
    subj2: _ClaimSubject,
    meta2: _HitMeta,
    *,
    identities: Sequence[CalculatorIdentity] = (),
    prev_matched_subj: _ClaimSubject | None = None,
    claim_text: str = "",
    pair_end: int = -1,
    target_start: int = -1,
    expr_trailing_gap: str = "",
) -> tuple[bool, CalculatorIdentity | None]:
    """Strictly verify target metric, exact residual tokens, claim+source periods, source compatibility, and sign for Strategy A ``a op b``.

    Named cross-metric identities come EXCLUSIVELY from governed ``CalculatorIdentity`` definitions (never a
    hardcoded domain allowlist); same-metric chronological differences remain purely domain-agnostic.
    """
    if (
        _has_forecast_annualize_or_bound(target_subj)
        or _has_forecast_annualize_or_bound(subj1)
        or _has_forecast_annualize_or_bound(subj2)
        or _has_trailing_qualifier(expr_trailing_gap)
        or _has_level_cue_before_target(target_subj, target)
    ):
        return False, None

    t_words = target_subj.close_mine
    want_up = bool(t_words & _INLINE_UP) and not bool(t_words & _INLINE_DOWN)
    want_down = bool(t_words & _INLINE_DOWN) and not bool(t_words & _INLINE_UP)
    has_dir_word = bool(t_words & (_INLINE_UP | _INLINE_DOWN))
    has_change_word = has_dir_word or bool(t_words & {"change", "changed", "delta", "diff", "difference"})

    if identities and not has_dir_word:
        decided = _match_identity(op, target, target_subj, f1, subj1, meta1, f2, subj2, meta2, identities)
        if decided is not None:
            return decided

    if op == "-":
        if target.kind != f1.kind or (target.currency or "") != (f1.currency or ""):
            return False, None
        sig1 = _metric_signature(subj1, f1, is_target=False)
        sig2 = _metric_signature(subj2, f2, is_target=False)
        sigt = _metric_signature(
            target_subj, target, extra_figs=(f1, f2), is_target=True, allow_change_nouns=True
        )
        if not (sig1 and sig1 == sig2 and (not sigt or sigt == sig1)):
            return False, None
        if not _source_hits_compatible(meta1, meta2, same_metric=True, claim_allow1=sig1, claim_allow2=sig1):
            return False, None
        if not sigt:
            if (
                prev_matched_subj is not None
                and _metric_signature(prev_matched_subj, is_target=False) != sig1
            ):
                return False, None
            if (
                claim_text
                and pair_end >= 0
                and target_start >= 0
                and not _gap_clean_for_trailing_delta(claim_text, pair_end, target_start, sig1)
            ):
                return False, None
        if not has_change_word:
            return False, None
        if bool(t_words & _INLINE_UP) and bool(t_words & _INLINE_DOWN):
            return False, None
        order = _chronological_order(subj1, subj2)
        if order == 0:
            return False, None
        if not _source_date_matches_claim(meta1, subj1.own_dates[0]) or not _source_date_matches_claim(
            meta2, subj2.own_dates[0]
        ):
            return False, None
        d_earlier = subj1.own_dates[0] if order < 0 else subj2.own_dates[0]
        d_later = subj2.own_dates[0] if order < 0 else subj1.own_dates[0]
        if target_subj.own_dates and not (
            len(target_subj.own_dates) == 1 and _same_date(target_subj.own_dates[0], d_later)
        ):
            return False, None
        if not _cadence_matches(target_subj, d_earlier, d_later):
            return False, None
        return _matches_wanted_direction(target, f1, f2, want_up, want_down, order)

    return False, None
