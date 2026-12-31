from __future__ import annotations

from collections.abc import Sequence
from typing import Any, NamedTuple

from session_svc.claims.arithmetic import BadFormula, evaluate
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
from session_svc.claims.inline_math.change_cue import ChangeCue, change_cue
from session_svc.claims.inline_math.compatible_sources import _source_hits_compatible
from session_svc.claims.inline_math.metrics import _metric_signature
from session_svc.claims.inline_math.operands import Operand, Target, worked_calculation
from session_svc.claims.periods.comparing import (
    _are_consecutive_periods,
    _date_granularity,
    _date_interval,
    _same_date,
    _source_date_matches_claim,
)
from session_svc.claims.periods.patterns import _INLINE_PP_RE
from session_svc.claims.rounding import _equals, _show
from session_svc.claims.subjects.names import names_in, owners_in
from session_svc.claims.vocabulary import Claim


class Series(NamedTuple):
    """What figures must share to be the same measurement at different dates."""

    metric: frozenset[str]
    names: frozenset[str]
    kind: str
    currency: str
    granularity: str


def prove_period_change(claim: Claim, target: Target, operands: Sequence[Operand]) -> dict[str, Any] | None:
    """Prove a figure stated as a change ("up 25%") between two dated figures of the same measurement."""
    if (
        _has_forecast_annualize_or_bound(target.subject)
        or _has_level_cue_before_target(target.subject, target.figure)
        or _measured_against_other(target.text, target.start, target.end)
    ):
        return None
    cue = change_cue(target)
    if cue is None:
        return None
    for series, dated in _operands_by_series(operands).items():
        if len(dated) < 2 or not _about_same_names(claim, target, series):
            continue
        pair = _periods_compared(target, series, dated)
        if pair is None:
            continue
        proved = _work_out_change(target, cue, *pair)
        if proved is not None:
            return proved
    return None


def _operands_by_series(operands: Sequence[Operand]) -> dict[Series, list[Operand]]:
    """Operands with one clear date, grouped by what they measure and ordered by date."""
    dated: dict[Series, list[tuple[Any, Operand]]] = {}
    for operand in operands:
        subject, figure = operand.subject, operand.figure
        if len(subject.own_dates) != 1 or _has_forecast_annualize_or_bound(subject):
            continue
        date = subject.own_dates[0]
        if not _source_date_matches_claim(operand.hit, date):
            continue
        granularity, interval = _date_granularity(date), _date_interval(date)
        if granularity is None or interval is None:
            continue
        metric = _metric_signature(subject, figure, is_target=False)
        if not metric:
            continue
        names = frozenset(names_in(subject.near, sure=True) | owners_in(subject.near))
        series = Series(metric, names, figure.kind, figure.currency or "", granularity)
        dated.setdefault(series, []).append((interval[0], operand))
    return {
        series: [operand for _, operand in sorted(items, key=lambda item: item[0])]
        for series, items in dated.items()
    }


def _about_same_names(claim: Claim, target: Target, series: Series) -> bool:
    if not target.names:
        return True
    if series.names:
        return target.names == series.names
    return not claim.about or target.names <= claim.about


def _periods_compared(target: Target, series: Series, dated: list[Operand]) -> tuple[Operand, Operand] | None:
    """The earlier and later operand the target compares, if the claim leaves no doubt about which two."""
    metric = _metric_signature(
        target.subject, target.figure, is_target=True, allow_pp_words=series.kind == "percent"
    )
    if metric:
        if metric != series.metric:
            return None
    elif _semicolon_between(target, dated):
        return None
    pair = _pair_ending_at_own_date(target, dated) if target.subject.own_dates else _only_pair(dated)
    if pair is None:
        return None
    earlier, later = pair
    if not _source_hits_compatible(
        earlier.hit,
        later.hit,
        same_metric=True,
        claim_allow1=series.metric,
        claim_allow2=series.metric,
    ):
        return None
    if not metric and not _follows_directly(target, series, earlier, later):
        return None
    if not _cadence_matches(target.subject, earlier.subject.own_dates[0], later.subject.own_dates[0]):
        return None
    return pair


def _semicolon_between(target: Target, dated: list[Operand]) -> bool:
    last_end = max(operand.end for operand in dated)
    start, end = sorted((last_end, target.start))
    return target.start >= 0 and ";" in target.text[start:end]


def _pair_ending_at_own_date(target: Target, dated: list[Operand]) -> tuple[Operand, Operand] | None:
    if len(target.subject.own_dates) != 1:
        return None
    date = target.subject.own_dates[0]
    if _target_date_is_base_ref(target.subject, date):
        return None
    at = next((i for i, o in enumerate(dated) if _same_date(o.subject.own_dates[0], date)), None)
    if not at:
        return None
    earlier, later = dated[at - 1], dated[at]
    if not _are_consecutive_periods(earlier.subject.own_dates[0], later.subject.own_dates[0]):
        return None
    return earlier, later


def _only_pair(dated: list[Operand]) -> tuple[Operand, Operand] | None:
    if len(dated) != 2:
        return None
    earlier, later = dated
    return (earlier, later) if _chronological_order(earlier.subject, later.subject) == -1 else None


def _follows_directly(target: Target, series: Series, earlier: Operand, later: Operand) -> bool:
    if target.previous is None or target.previous.start not in (earlier.start, later.start):
        return False
    return target.start >= 0 and _gap_clean_for_trailing_delta(
        target.text,
        max(earlier.end, later.end),
        target.start,
        series.metric,
        allow_pp_words=series.kind == "percent",
    )


def _work_out_change(
    target: Target, cue: ChangeCue, earlier: Operand, later: Operand
) -> dict[str, Any] | None:
    inputs = {"a": earlier.figure, "b": later.figure}
    quotes = [earlier.evidence.quote, later.evidence.quote]
    for expression in _change_expressions(target, earlier):
        try:
            change = evaluate(expression, {name: figure.value for name, figure in inputs.items()})
        except BadFormula:
            continue
        expected = cue.expected(change, target.figure.value)
        if expected is not None and _equals(target.figure, expected, inputs, expression, quotes):
            return worked_calculation(target, expression, earlier, later, _show(change))
    return None


def _change_expressions(target: Target, earlier: Operand) -> list[str]:
    figure, base = target.figure, earlier.figure
    in_points = bool(_INLINE_PP_RE.search(target.subject.near))
    if base.kind == "percent":
        if figure.kind == "percent" and in_points:
            return ["b - a"]
        return ["(b - a) * 10000"] if figure.kind == "bps" else []
    if figure.kind == "bps" or in_points:
        return []
    expressions = []
    if figure.kind == base.kind and (figure.currency or "") == (base.currency or ""):
        expressions.append("b - a")
    if figure.kind == "percent" and not figure.currency and base.value > 0:
        expressions.append("(b - a) / a")
    return expressions
