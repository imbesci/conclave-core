"""The formula language of a calculator: read the text into a tree, check the tree, walk the tree.

A formula is data an agent wrote, so nothing here runs code: no ``eval``, no attribute access, no names from outside the
document. ``conclave-edge/web/src/lib/scenario-engine.ts`` is the same language for instant sliders, and
``tests/scenario_cases.json`` holds both to the same answers. Change one, change the other, add a case.

The language:

* Numbers (``1.5``, ``5%``, ``25bps``), ``true``/``false``, names from the document, ``+ - * / ^``, comparisons, ``and or not``.
* ``if(test, then, otherwise)`` only looks at the branch it takes. ``and``/``or`` look at everything, as Excel does.
* A per-period name means this period's value inside a per-period formula. ``prev(name, start)`` is the period before.
* ``sum avg min max`` of one per-period value run over all its periods: ``min(cover)``. Given several arguments they work
  on this period's values: ``max(cash, 0)``.
* ``npv irr xirr pmt pv fv`` have Excel's definitions, argument order and signs. ``npv`` discounts its first value by one
  period, and money paid out is negative.
* Anything that has no answer (division by zero, no rate that fits) is a ``Failure`` that travels to whatever uses it.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

MAX_CHARS = 600


MAX_NODES = 240


MAX_DEPTH = 24


MAX_STEPS = 400_000


EPOCH = dt.date(1899, 12, 30)


MIN_DAY, MAX_DAY = 61, 109_574


Node = tuple


class FormulaError(ValueError):
    """The formula can't be read, or doesn't make sense. The text is written for whoever wrote the formula."""


class TooLarge(RuntimeError):
    """The model needs more steps than we allow."""


@dataclass(frozen=True)
class Failure:
    """A value that can't be calculated, why, and the name it started at."""

    reason: str
    at: str = ""


_TOKEN_RE = re.compile(
    r"""\s*(?:
      (?P<num>(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)(?P<unit>\s*%|\s?bps\b)?
    | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
    | "(?P<dq>[^"]*)" | '(?P<sq>[^']*)'
    | (?P<op>\*\*|==|!=|<>|<=|>=|[-+*/^(),=<>])
    )""",
    re.VERBOSE,
)


_TIDY = str.maketrans(
    {"×": "*", "÷": "/", "−": "-", "–": "-", "≤": "\x01", "≥": "\x02", "≠": "\x03", "“": '"', "”": '"'}
)


_SAME_OP = {"**": "^", "==": "=", "<>": "!="}


_COMPARE = {"=", "!=", "<", "<=", ">", ">="}


KEYWORDS = {"and", "or", "not", "true", "false", "if", "prev", "period", "periods"}


FUNCTIONS: dict[str, tuple[int, int]] = {
    "if": (3, 3), "and": (1, 20), "or": (1, 20), "not": (1, 1), "prev": (2, 2),
    "sum": (1, 20), "avg": (1, 20), "min": (1, 20), "max": (1, 20),
    "abs": (1, 1), "round": (1, 2), "floor": (1, 1), "ceil": (1, 1), "sqrt": (1, 1),
    "pow": (2, 2), "exp": (1, 1), "ln": (1, 1),
    "npv": (2, 20), "irr": (1, 20), "xirr": (2, 2), "pmt": (3, 4), "pv": (3, 4), "fv": (3, 4),
    "at": (2, 2), "first": (1, 1), "last": (1, 1), "lookup": (2, 2),
    "date": (3, 3), "year": (1, 1), "month": (1, 1), "day": (1, 1), "edate": (2, 2), "yearfrac": (2, 2),
}  # fmt: skip


FLEXIBLE = {"sum", "avg", "min", "max"}


WHOLE = {"npv", "irr", "xirr", "at", "first", "last"}


_OTHER_NAMES = {
    "average": "avg", "mean": "avg", "log": "ln", "power": "pow", "iff": "if", "iferror": "if", "ifs": "if",
    "index": "at", "vlookup": "lookup", "xlookup": "lookup", "roundup": "ceil", "rounddown": "floor", "int": "floor",
    "ceiling": "ceil", "offset": "prev", "lag": "prev", "previous": "prev",
}  # fmt: skip
