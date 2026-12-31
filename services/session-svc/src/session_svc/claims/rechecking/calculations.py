from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.evidence.figures import Figure, figures_in, matching_figures
from session_svc.claims.rechecking.formula import CalculationProblem, Formula
from session_svc.claims.rechecking.quotes import Quote, QuoteFinder
from session_svc.claims.rounding import _show


@dataclass
class Inputs:
    """The inputs of a calculation that were confirmed in their sources."""

    figures: dict[str, Figure] = field(default_factory=dict)
    shown: list[dict[str, Any]] = field(default_factory=list)
    quotes: list[Quote] = field(default_factory=list)
    column_dates: list[DateMention] = field(default_factory=list)


@dataclass
class WorkedCalculations:
    """What the proposed calculations prove, which figures are still missing, and what last went wrong."""

    missing: list[Figure]
    calculations: list[dict[str, Any]] = field(default_factory=list)
    quotes: list[Quote] = field(default_factory=list)
    column_dates: list[DateMention] = field(default_factory=list)
    problem: str = ""

    def add(self, calculation: Mapping[str, Any], finder: QuoteFinder) -> None:
        inputs = _confirmed_inputs(calculation, finder)
        expression = str(calculation.get("expression") or calculation.get("formula") or "")
        given, result = Formula(expression, inputs.figures, inputs.quotes).figures_given(self.missing)
        self.missing = [figure for figure in self.missing if figure not in given]
        self.quotes.extend(inputs.quotes)
        self.column_dates.extend(inputs.column_dates)
        self.calculations.append(
            {
                "figure": given[0].raw,
                "expression": expression[:300],
                "inputs": inputs.shown,
                "result": _show(result),
            }
        )


def work_out(
    proposed: Sequence[Mapping[str, Any]], missing: list[Figure], finder: QuoteFinder
) -> WorkedCalculations:
    worked = WorkedCalculations(missing)
    for calculation in proposed:
        try:
            worked.add(calculation, finder)
        except CalculationProblem as problem:
            worked.problem = str(problem)
    return worked


def _confirmed_inputs(calculation: Mapping[str, Any], finder: QuoteFinder) -> Inputs:
    inputs = Inputs()
    for proposed in (calculation.get("inputs") or [])[:20]:
        quote = finder.find(proposed)
        stated = figures_in(str(proposed.get("value") or ""))
        column = _column_with(stated[0], quote) if quote and len(stated) == 1 else None
        if quote is None or column is None:
            raise CalculationProblem("An input to this calculation isn't in its source.")
        name = str(proposed.get("name") or "")
        inputs.figures[name] = stated[0]
        inputs.quotes.append(quote)
        inputs.column_dates.extend(dates_in(column) if column else [])
        inputs.shown.append(
            {
                "name": name,
                "value": str(proposed["value"])[:60],
                "evidence": quote.ref.model_dump(exclude_none=True),
            }
        )
    return inputs


def _column_with(figure: Figure, quote: Quote) -> str | None:
    """The header (or "") of the quoted column that has the figure, or None if the quote doesn't have it."""
    return next((column for found, column in quote.figures if matching_figures(figure, [found])), None)
