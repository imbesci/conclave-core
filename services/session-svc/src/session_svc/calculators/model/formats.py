"""A calculator as a document: what one may contain, whether it holds together, and what it works out to.

The document is plain JSON that an agent wrote or a person changed. ``normalise`` is the only way in: it checks everything
and says what to fix in words the author can act on. ``Model`` runs a checked document.

Outside a formula every value is written the way a person would say it: 5 means 5%, 250 means 250 bps, a date is
"2026-12-31". Inside a formula a percent or bps input is a fraction, so ``debt * rate`` needs no dividing by 100. The
number keys of a table are compared inside formulas, so they are written that way too: 0.5 for 50%.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from session_svc.calculators.formula import grammar, numbers
from session_svc.calculators.formula.grammar import Failure

NUMBER_TYPES = ("number", "percent", "bps", "multiple", "currency")


INPUT_TYPES = (*NUMBER_TYPES, "date", "choice", "switch")


FORMATS = (*NUMBER_TYPES, "date", "yes_no")


SCALE = {"percent": 100.0, "bps": 10_000.0}


OPS = ("=", "!=", "<", "<=", ">", ">=")


MAX_INPUTS, MAX_FORMULAS, MAX_TABLES, MAX_ROWS = 40, 80, 8, 50


MAX_OUTPUTS, MAX_CHARTS, MAX_CASES, MAX_PERIODS, MAX_GRID = 16, 4, 20, 60, 9


MAX_PROBLEMS = 12


SWEEP_POINTS = 25


MAX_TOTAL_STEPS = 2_000_000


BIGGEST = 1e15


_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")


_THRESHOLD_RE = re.compile(
    r"\s*(>=|<=|!=|<>|==|=|>|<|≥|≤)?\s*(-?\d+(?:\.\d+)?)\s*(?:%|x|bps)?\s*", re.IGNORECASE
)


_SYMBOL_RE = re.compile(r"([A-Z]{0,3}[$€£¥₹])\s*(.*)")


class ScenarioProblems(ValueError):
    """The document can't be accepted. ``problems`` are sentences for its author."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def tidy(x: float) -> float | int:
    """5.0 is written 5, so that saving a document twice gives the same text."""
    return int(x) if isinstance(x, float) and x.is_integer() and abs(x) < BIGGEST else x


def to_inner(kind: str, value: Any) -> Any:
    """The value a formula sees for a value written in the document."""
    if kind == "date":
        return float(numbers.to_day(dt.date.fromisoformat(value)))
    if kind == "switch":
        return bool(value)
    if kind == "choice":
        return str(value)
    return float(value) / SCALE.get(kind, 1.0)


def shown_number(value: float, fmt: str) -> float:
    return value * SCALE.get(fmt, 1.0)


def _places(x: float) -> int:
    """Decimals needed to write ``x`` out, up to six."""
    text = f"{float(f'{x:.9e}'):.10f}".rstrip("0")
    return min(6, len(text.partition(".")[2]))


def _with_unit(x: float, places: int, fmt: str, unit: str) -> str:
    x = numbers.round_half_away(x, places)
    sign, body = ("-" if x < 0 else ""), f"{abs(x):,.{places}f}" if abs(x) < BIGGEST else f"{abs(x):.3e}"
    if fmt == "percent":
        return f"{sign}{body}%"
    if fmt == "bps":
        return f"{sign}{body} bps"
    if fmt == "multiple":
        return f"{sign}{body}x"
    symbol = _SYMBOL_RE.fullmatch(unit)
    if symbol:
        return f"{sign}{symbol[1]}{body}{symbol[2]}"
    return f"{sign}{body} {unit}" if unit else f"{sign}{body}"


def format_day(day: float) -> str:
    d = numbers.from_day(day)
    return f"{d.day} {d:%b} {d.year}"


def format_value(value: Any, fmt: str, unit: str = "", decimals: int | None = None) -> str:
    """A result the way a person reads it: $412.0m, 3.42x, 5.5%, 31 Dec 2026, Yes."""
    if value is None or isinstance(value, Failure):
        return "Can't be calculated"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if fmt == "date":
        return format_day(value) if grammar.MIN_DAY <= value < grammar.MAX_DAY + 1 else "Can't be calculated"
    x = shown_number(value, fmt)
    if decimals is None:
        decimals = {"percent": 1, "bps": 0, "multiple": 2, "currency": 1}.get(
            fmt, min(2, _places(numbers.round_half_away(x, 2)))
        )
    return _with_unit(x, decimals, fmt, unit)


def format_input(inp: dict[str, Any], value: Any) -> str:
    """An input's value as written in the document, with its unit."""
    if isinstance(value, list):
        return ", ".join(format_input(inp, v) for v in value)
    kind = inp["type"]
    if kind == "choice":
        return str(value)
    if kind == "switch":
        return "On" if value else "Off"
    if kind == "date":
        return format_day(to_inner(kind, value))
    return _with_unit(float(value), _places(float(value)), kind, inp.get("unit", ""))


def tone_of(output: dict[str, Any], value: Any) -> str:
    """ "good", "bad" or "" for a result, by the output's own thresholds. Bad wins when both apply."""
    if value is None or isinstance(value, Failure):
        return ""
    for tone in ("bad", "good"):
        rule = output.get(tone)
        if rule is None:
            continue
        want = rule["value"]
        if isinstance(value, bool) or isinstance(want, bool):
            hit = value is want
        else:
            x, op = shown_number(value, output["format"]), rule["op"]
            same = numbers.same_number(x, float(want))
            hit = {
                "=": same,
                "!=": not same,
                "<": x < want and not same,
                "<=": x < want or same,
                ">": x > want and not same,
                ">=": x > want or same,
            }[op]
        if hit:
            return tone
    return ""
