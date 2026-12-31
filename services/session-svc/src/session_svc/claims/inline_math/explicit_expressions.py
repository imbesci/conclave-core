from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from decimal import Decimal
from itertools import pairwise
from typing import Any

from session_svc.claims.arithmetic import BadFormula, evaluate
from session_svc.claims.calculator_identities import CalculatorIdentity
from session_svc.claims.claim_subject import _trailing_gap_after_pos
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.inline_math.expressions import (
    _INLINE_BEFORE_PAREN_RE,
    _INLINE_BINOP_RE,
    _INLINE_EQ_AFTER_RE,
    _INLINE_EQ_BEFORE_RE,
)
from session_svc.claims.inline_math.metric_match import _strategy_a_metric_compatible
from session_svc.claims.inline_math.operands import Operand, Target, worked_calculation
from session_svc.claims.rounding import _equals, _show
from session_svc.claims.subjects.names import names_in, owners_in
from session_svc.claims.vocabulary import Claim

_OPERATORS = {"−": "-", "×": "*"}
_RATIO_DIVISORS = {"percent": Decimal(100), "bps": Decimal(10_000)}


@dataclass(frozen=True, slots=True)
class ExplicitExpression:
    """Arithmetic written out in the claim, such as ``$300M / $100M``."""

    first: Operand
    op: str
    second: Operand

    @property
    def start(self) -> int:
        return self.first.start

    @property
    def end(self) -> int:
        return self.second.end


def find_explicit_expressions(text: str, operands: Sequence[Operand]) -> list[ExplicitExpression]:
    found = []
    for first, second in pairwise(operands):
        written = _INLINE_BINOP_RE.match(text[first.end : second.start])
        if not written:
            continue
        op = _OPERATORS.get(written[1], written[1])
        if _units_combine(op, first.figure, second.figure):
            found.append(ExplicitExpression(first, op, second))
    return found


def _units_combine(op: str, a: Figure, b: Figure) -> bool:
    if a.currency and b.currency and a.currency != b.currency:
        return False
    return op not in ("+", "-") or (a.kind == b.kind and (a.currency or "") == (b.currency or ""))


def prove_stated_result(
    claim: Claim,
    target: Target,
    expressions: Sequence[ExplicitExpression],
    figure_spans: list[tuple[int, int]],
    identities: Sequence[CalculatorIdentity],
    used_labels: set[int],
) -> dict[str, Any] | None:
    """Prove a figure that stands next to arithmetic written out in the claim, noting which calculator it matches."""
    if target.start < 0:
        return None
    calculator_words = _calculator_words(identities)
    for expression in expressions:
        if not _names_agree(claim, target, expression, calculator_words):
            continue
        close_end = _adjacent_end(target, expression)
        if close_end is None:
            continue
        gap = (
            _trailing_gap_after_pos(target.text, close_end, figure_spans)
            if target.end <= expression.start
            else ""
        )
        compatible, identity = _matches_metric(target, expression, identities, gap)
        if not compatible:
            continue
        proved = _evaluate_expression(target, expression)
        if proved is None:
            continue
        if identity is not None:
            proved["calculator"] = identity.calc_id
            if identity.calc_db_id:
                proved["calculator_id"] = identity.calc_db_id
            used_labels.update(identity.label_ids)
        return proved
    return None


def _calculator_words(identities: Sequence[CalculatorIdentity]) -> frozenset[str]:
    return frozenset().union(
        *(tokens for i in identities for tokens in (*i.target_tokens, *i.lhs_tokens, *i.rhs_tokens))
    )


def _names_agree(
    claim: Claim, target: Target, expression: ExplicitExpression, calculator_words: frozenset[str]
) -> bool:
    first, second = (
        (names_in(o.subject.near) | owners_in(o.subject.near)) - calculator_words
        for o in (expression.first, expression.second)
    )
    if first and second and first != second:
        return False
    allowed = first | second | (claim.about - calculator_words)
    wanted = target.names - calculator_words
    return not wanted or not allowed or wanted <= allowed


def _adjacent_end(target: Target, expression: ExplicitExpression) -> int | None:
    """Where the expression ends, closing bracket included, if the target stands right beside it."""
    if target.end <= expression.start:
        gap = target.text[target.end : expression.start]
        rest = target.text[expression.end :]
        if _INLINE_BEFORE_PAREN_RE.match(gap) and rest.lstrip().startswith(")"):
            return expression.end + rest.index(")") + 1
        return expression.end if _INLINE_EQ_BEFORE_RE.match(gap) else None
    if expression.end <= target.start and _INLINE_EQ_AFTER_RE.match(
        target.text[expression.end : target.start]
    ):
        return expression.end
    return None


def _matches_metric(
    target: Target, expression: ExplicitExpression, identities: Sequence[CalculatorIdentity], gap: str
) -> tuple[bool, CalculatorIdentity | None]:
    first, second, previous = expression.first, expression.second, target.previous
    return _strategy_a_metric_compatible(
        expression.op,
        target.figure,
        target.subject,
        first.figure,
        first.subject,
        first.hit,
        second.figure,
        second.subject,
        second.hit,
        identities=identities,
        prev_matched_subj=previous.subject if previous else None,
        claim_text=target.text,
        pair_end=previous.end if previous else -1,
        target_start=target.start,
        expr_trailing_gap=gap,
    )


def _evaluate_expression(target: Target, expression: ExplicitExpression) -> dict[str, Any] | None:
    first, second = expression.first, expression.second
    a, b = first.figure, second.figure
    if expression.op in ("*", "/"):
        a, b = _as_fraction(a), _as_fraction(b)
    written = f"a {expression.op} b"
    try:
        value = evaluate(written, {"a": a.value, "b": b.value})
    except BadFormula:
        return None
    if not _equals(
        target.figure,
        value,
        {"a": a, "b": b},
        written,
        [first.evidence.quote, second.evidence.quote],
        percent_inputs_scaled=a is not first.figure or b is not second.figure,
    ):
        return None
    return worked_calculation(target, written, first, second, _show(value))


def _as_fraction(figure: Figure) -> Figure:
    divisor = _RATIO_DIVISORS.get(figure.kind)
    if divisor is None:
        return figure
    return replace(
        figure, value=figure.value / divisor, kind="amount", has_unit=False, step=figure.step / divisor
    )
