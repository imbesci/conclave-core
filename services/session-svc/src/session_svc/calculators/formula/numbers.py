from __future__ import annotations

import datetime as dt
import math
from decimal import ROUND_HALF_UP, Context
from itertools import pairwise

from session_svc.calculators.formula.grammar import EPOCH, MAX_DAY, MIN_DAY, Failure


def same_number(a: float, b: float) -> bool:
    """Equal apart from the last bits, so 0.1 + 0.2 is 0.3 and a covenant met exactly is met."""
    return a == b or abs(a - b) <= 1e-12 * max(abs(a), abs(b))


def round_half_away(x: float, digits: int = 0) -> float:
    """Excel's ROUND: halves away from zero, judged on 15 significant digits so 1.005 rounds to 1.01."""
    scale = 10.0 ** abs(digits)
    scaled = abs(x) * scale if digits >= 0 else abs(x) / scale
    if scaled >= 1e15:
        return x
    shown = Context(prec=15, rounding=ROUND_HALF_UP).create_decimal(scaled)
    whole = math.floor(float(shown) + 0.5)
    out = whole / scale if digits >= 0 else whole * scale
    return -out if x < 0 else out


def to_day(value: dt.date) -> int:
    return (value - EPOCH).days


def from_day(day: float) -> dt.date:
    return EPOCH + dt.timedelta(days=math.floor(day))


class _Fail(Exception):
    def __init__(self, failure: Failure) -> None:
        self.failure = failure


def _fail(reason: str) -> _Fail:
    return _Fail(Failure(reason))


def _finite(x: float) -> float:
    if not math.isfinite(x):
        raise _fail("the result is too large")
    return x


def _divide(a: float, b: float) -> float:
    if b == 0:
        raise _fail("it divides by zero")
    return _finite(a / b)


def _power(a: float, b: float) -> float:
    if a == 0 and b <= 0:
        raise _fail("zero to the power of zero or less has no value")
    if a < 0 and b != math.floor(b):
        raise _fail("a negative number has no fractional power")
    try:
        return _finite(math.pow(a, b))
    except OverflowError:
        raise _fail("the result is too large") from None


def _date_value(day: float) -> dt.date:
    if not MIN_DAY <= day < MAX_DAY + 1:
        raise _fail("the date is outside 1900 to 2199")
    return from_day(day)


def _whole_number(x: float, what: str) -> int:
    n = math.floor(x + 0.5)
    if not same_number(x, float(n)):
        raise _fail(f"{what} must be a whole number")
    return n


def _signs(flows: list[float]) -> int:
    signs = [v > 0 for v in flows if v != 0]
    return sum(1 for a, b in pairwise(signs) if a != b)
