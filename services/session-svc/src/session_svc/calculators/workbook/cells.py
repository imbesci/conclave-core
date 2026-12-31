"""A calculator as an Excel workbook with live formulas, laid out here as plain cells and written to a file by the edge.

Every formula of the calculator becomes an Excel formula, so changing a blue cell on the Inputs sheet recalculates the lot,
including the sensitivity table and the saved cases. Two sheets of workings at the end repeat the formulas those two need,
one row for each table cell or case. Money over time uses Excel's own NPV, IRR, XIRR, PMT, PV and FV, whose definitions and
signs the calculator shares: NPV discounts its first value by one period, and money paid out is negative.

One difference remains: when several rates fit the same cash flows the calculator refuses, and Excel shows one of them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from session_svc.calculators.formula import grammar
from session_svc.calculators.formula.grammar import Failure, Node
from session_svc.calculators.model.formats import format_value

MAX_COPY_CELLS = 20_000


MAX_COPY_COLUMNS = 400


MAX_FORMULA = 8000


_DIRECT = {
    "abs": "ABS",
    "sqrt": "SQRT",
    "exp": "EXP",
    "ln": "LN",
    "floor": "INT",
    "if": "IF",
    "and": "AND",
    "or": "OR",
    "not": "NOT",
}


_LISTS = {"sum": "SUM", "avg": "AVERAGE", "min": "MIN", "max": "MAX"}


_LEVEL = {"=": 1, "!=": 1, "<": 1, "<=": 1, ">": 1, ">=": 1, "+": 2, "-": 2, "*": 3, "/": 3, "^": 4}


_ATOM = 9


_MIN_DAY = grammar.MIN_DAY


_MAX_DAY = grammar.MAX_DAY


_MIN_DATE_MONTH = 1900 * 12 + 2


def _int_literal(node: Node) -> int | None:
    if node[0] == "num" and node[1].is_integer():
        return int(node[1])
    if node[0] == "neg" and node[1][0] == "num" and node[1][1].is_integer():
        return -int(node[1][1])
    return None


def _not_whole(node: Node, text: str) -> str | None:
    if _int_literal(node) is not None:
        return None
    return f"ABS(({text})-ROUND({text},0))>1E-12*MAX(1,ABS({text}))"


def _as_whole(node: Node, text: str) -> str:
    n = _int_literal(node)
    return str(n) if n is not None else f"ROUND({text},0)"


@dataclass
class Sheet:
    name: str
    widths: list[float]
    freeze: str = ""
    cells: list[list[Any]] = field(default_factory=list)
    lists: list[list[Any]] = field(default_factory=list)

    def put(self, row: int, col: int, content: Any, style: str = "", fmt: str = "") -> None:
        if content is None or content == "":
            return
        kind = "b" if isinstance(content, bool) else "n" if isinstance(content, (int, float)) else "s"
        self.cells.append([row, col, kind, content, None, style, fmt])

    def formula(self, row: int, col: int, text: str, value: Any, style: str = "", fmt: str = "") -> None:
        if len(text) > MAX_FORMULA:
            return self.put(
                row, col, format_value(None, "number") if isinstance(value, Failure) else value, style, fmt
            )
        self.cells.append([row, col, "f", text, None if isinstance(value, Failure) else value, style, fmt])


@dataclass(frozen=True)
class Spot:
    """Where a name's value is: one cell, or a row of ``length`` cells, one for each period."""

    sheet: str
    row: int
    col: int
    length: int = 0
    over: int = 1


def column(n: int) -> str:
    out = ""
    while n:
        n, rest = divmod(n - 1, 26)
        out = chr(65 + rest) + out
    return out


def _number(x: float) -> str:
    return repr(int(x)) if x.is_integer() and abs(x) < 1e15 else repr(x).upper()
