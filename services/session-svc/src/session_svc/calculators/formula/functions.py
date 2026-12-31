from __future__ import annotations

import calendar
import datetime as dt
import math
from collections.abc import Callable
from typing import Any

from session_svc.calculators.formula.finance import _fv, _pmt, _pv
from session_svc.calculators.formula.grammar import MAX_DAY, MIN_DAY
from session_svc.calculators.formula.numbers import (
    _date_value,
    _fail,
    _finite,
    _power,
    _whole_number,
    round_half_away,
    to_day,
)


def _month(n: int) -> tuple[int, int]:
    """Year and month of the ``n``-th month since year 0."""
    y, m = n // 12, n % 12 + 1
    if not 1900 <= y <= 2199:
        raise _fail("the date is outside 1900 to 2199")
    return y, m


def _in_calendar(day: int) -> float:
    if not MIN_DAY <= day <= MAX_DAY:
        raise _fail("the date is outside 1900 to 2199")
    return float(day)


def _date(y: float, m: float, d: float) -> float:
    """Excel's DATE: month 13 is next January, and day 0 is the last day of the month before."""
    year = _whole_number(y, "the year")
    if not 1900 <= year <= 2199:
        raise _fail("the date is outside 1900 to 2199")
    month_idx = year * 12 + _whole_number(m, "the month") - 1
    if month_idx < 1900 * 12 + 2:
        raise _fail("the date is outside 1900 to 2199")
    first = dt.date(*_month(month_idx), 1)
    return _in_calendar(to_day(first) + _whole_number(d, "the day") - 1)


def _edate(day: float, months: float) -> float:
    d = _date_value(day)
    y, m = _month(d.year * 12 + d.month - 1 + _whole_number(months, "the number of months"))
    return _in_calendar(to_day(dt.date(y, m, min(d.day, calendar.monthrange(y, m)[1]))))


def _exp(x: float) -> float:
    try:
        return _finite(math.exp(x))
    except OverflowError:
        raise _fail("the result is too large") from None


def _ln(x: float) -> float:
    if x <= 0:
        raise _fail("only a number above zero has a logarithm")
    return math.log(x)


def _sqrt(x: float) -> float:
    if x < 0:
        raise _fail("a negative number has no square root")
    return math.sqrt(x)


def _financial(fn: Callable[[float, float, float, float], float]) -> Callable[..., float]:
    return lambda a, b, c, d=0.0: _finite(fn(a, b, c, d))


_SIMPLE: dict[str, Callable[..., Any]] = {
    "and": lambda *v: all(v),
    "or": lambda *v: any(v),
    "not": lambda v: not v,
    "abs": abs,
    "round": lambda x, digits=0.0: round_half_away(x, int(digits)),
    "floor": lambda x: float(math.floor(x)),
    "ceil": lambda x: float(math.ceil(x)),
    "sqrt": _sqrt,
    "pow": _power,
    "exp": _exp,
    "ln": _ln,
    "pmt": _financial(_pmt),
    "pv": _financial(_pv),
    "fv": _financial(_fv),
    "date": _date,
    "year": lambda d: float(_date_value(d).year),
    "month": lambda d: float(_date_value(d).month),
    "day": lambda d: float(_date_value(d).day),
    "edate": _edate,
    "yearfrac": lambda a, b: (b - a) / 365,
}
