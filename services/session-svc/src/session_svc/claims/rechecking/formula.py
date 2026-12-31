from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from decimal import Decimal
from enum import Enum

from session_svc.claims.arithmetic import BadFormula, evaluate
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.rechecking.quotes import Quote
from session_svc.claims.rounding import _analyze_pct_dimensions, _equals, _show, as_fraction


class CalculationProblem(Exception):
    """Why a proposed calculation doesn't prove anything, in words for the reader."""


class _Reading(Enum):
    AS_WRITTEN = "percentages entered as written, so 25% is 25"
    AS_FRACTIONS = "percentages entered as fractions, so 25% is 0.25"


class Formula:
    """A proposed expression with its inputs, worked out only in the readings that are asked for."""

    def __init__(self, expression: str, inputs: Mapping[str, Figure], quotes: Sequence[Quote]) -> None:
        self.expression = expression
        self._quotes = quotes
        self._inputs = {
            _Reading.AS_WRITTEN: inputs,
            _Reading.AS_FRACTIONS: {name: as_fraction(figure) for name, figure in inputs.items()},
        }
        self._results: dict[_Reading, Decimal] = {}
        self._percent_power = 0
        self._consistent = True
        self._has_percent = self._scales_itself = self._multiplies = False
        try:
            tree = ast.parse(expression.strip(), mode="eval").body
        except SyntaxError:
            return
        self._percent_power, self._consistent, self._has_percent, self._scales_itself = (
            _analyze_pct_dimensions(tree, inputs)
        )
        self._multiplies = any(
            isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Div, ast.Pow))
            for node in ast.walk(tree)
        )

    def figures_given(self, figures: Sequence[Figure]) -> tuple[list[Figure], Decimal]:
        """Which of the figures the formula gives, and its result for the first of them."""
        given: list[tuple[Figure, Decimal]] = []
        mismatched = False
        for figure in figures:
            reading = self._reading_for(figure)
            if reading is None:
                mismatched = True
                continue
            result = self._result(reading)
            if self._gives(figure, result, reading):
                given.append((figure, result))
        if not given:
            raise CalculationProblem(self._why_none(mismatched))
        return [figure for figure, _ in given], given[0][1]

    def _reading_for(self, figure: Figure) -> _Reading | None:
        wanted_power = {"percent": 2, "bps": 4}.get(figure.kind, 0)
        if not self._has_percent or (self._consistent and self._percent_power in (0, wanted_power)):
            return _Reading.AS_WRITTEN
        return None if self._scales_itself else _Reading.AS_FRACTIONS

    def _result(self, reading: _Reading) -> Decimal:
        if reading not in self._results:
            values = {name: figure.value for name, figure in self._inputs[reading].items()}
            try:
                self._results[reading] = evaluate(self.expression, values)
            except BadFormula as error:
                raise CalculationProblem(f"The calculation couldn't be confirmed: {error}.") from error
        return self._results[reading]

    def _gives(self, figure: Figure, result: Decimal, reading: _Reading) -> bool:
        percent_cancels_out = self._has_percent and self._percent_power == 0 and self._multiplies
        return _equals(
            figure,
            result,
            self._inputs[reading],
            self.expression,
            [quote.text for quote in self._quotes],
            [quote.row for quote in self._quotes],
            percent_inputs_scaled=reading is _Reading.AS_FRACTIONS or percent_cancels_out,
        )

    def _why_none(self, mismatched: bool) -> str:
        result = self._results.get(_Reading.AS_FRACTIONS, self._results.get(_Reading.AS_WRITTEN))
        if result is not None:
            return f"The inputs give {_show(result)}, not the figure in the answer."
        if mismatched:
            return "The calculation's percentage scaling doesn't match its inputs."
        return "The calculation couldn't be confirmed."
