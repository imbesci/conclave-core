from __future__ import annotations

import math
from collections.abc import Callable

from session_svc.calculators.formula.numbers import _date_value, _divide, _fail, _finite, _signs

_NO_RATE = "no rate makes these cash flows balance"


_MANY_RATES = "more than one rate makes these cash flows balance, so none of them is the return"


def _solve(f: Callable[[float], float], grid: list[float], unique: bool) -> float:
    """The one point on ``grid``'s range where ``f`` crosses zero. Refuses when there is none, or several."""
    points = [grid[0], grid[-1]] if unique else grid
    brackets: list[tuple[float, float, float]] = []
    last_x, last_y = points[0], f(points[0])
    if last_y == 0:
        brackets.append((last_x, last_x, 0.0))
    for x in points[1:]:
        y = f(x)
        if y == 0:
            brackets.append((x, x, 0.0))
        elif last_y != 0 and (last_y < 0) != (y < 0):
            brackets.append((last_x, x, last_y))
        last_x, last_y = x, y
    if not brackets:
        raise _fail(_NO_RATE)
    if len(brackets) > 1:
        raise _fail(_MANY_RATES)
    lo, hi, at_lo = brackets[0]
    if at_lo == 0:
        return lo
    for _ in range(200):
        mid = (lo + hi) / 2
        if mid <= lo or mid >= hi:
            break
        y = f(mid)
        if y == 0:
            return mid
        if (y < 0) == (at_lo < 0):
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


_MIN_LOG_RATE = -math.log(100.0)


_MAX_LOG_RATE = math.log(10_000.0)


_FACTORS = [10.0 ** (-4.0 + 6.0 * i / 400) for i in range(401)]


_LOG_RATES = [_MIN_LOG_RATE + (_MAX_LOG_RATE - _MIN_LOG_RATE) * i / 400 for i in range(401)]


def _scale_flows(flows: list[float]) -> list[float]:
    peak = max(abs(v) for v in flows)
    scale = math.ldexp(1.0, math.frexp(peak)[1] - 1) if peak > 0 else 1.0
    return [v / scale for v in flows] if scale > 0 and math.isfinite(scale) else flows


def irr(flows: list[float]) -> float:
    """The rate at which ``flows``, one period apart starting now, are worth nothing. Excel's IRR, without a guess."""
    start = next((i for i, v in enumerate(flows) if v != 0), len(flows))
    end = len(flows)
    while end > start and flows[end - 1] == 0:
        end -= 1
    flows = flows[start:end]
    changes = _signs(flows)
    if not changes:
        raise _fail("a return needs money going out and money coming back")
    scaled = _scale_flows(flows)
    back = scaled[::-1]

    def worth(x: float) -> float:
        total = 0.0
        if x <= 1.0:
            for v in back:
                total = total * x + v
        else:
            inv = 1.0 / x
            for v in scaled:
                total = total * inv + v
        return total

    return 1 / _solve(worth, _FACTORS, changes == 1) - 1


def xirr(flows: list[float], days: list[float]) -> float:
    """Like ``irr`` with a date for each flow and a 365-day year. Excel's XIRR, without a guess."""
    for d in days:
        _date_value(d)
    whole = [math.floor(d) for d in days]
    if any(d < whole[0] for d in whole):
        raise _fail("the first date must be the earliest")
    net: dict[int, float] = {}
    mag: dict[int, float] = {}
    for d, v in zip(whole, flows, strict=True):
        net[d] = _finite(net.get(d, 0.0) + v)
        mag[d] = _finite(mag.get(d, 0.0) + abs(v))
    pairs = sorted((d, v) for d, v in net.items() if abs(v) > 1e-12 * mag[d])
    if len(pairs) < 2:
        raise _fail("a return needs cash flows on more than one date")
    ordered_flows = _scale_flows([v for _, v in pairs])
    changes = _signs(ordered_flows)
    if not changes:
        raise _fail("a return needs money going out and money coming back")
    first_day = pairs[0][0]
    years = [(d - first_day) / 365 for d, _ in pairs]
    longest = years[-1]

    def worth(u: float) -> float:
        origin = longest if u < 0 else 0.0
        total = 0.0
        for v, y in zip(ordered_flows, years, strict=True):
            total += v * math.exp(-u * (y - origin))
        return total

    return math.exp(_solve(worth, _LOG_RATES, changes == 1)) - 1


def _growth(rate: float, n: float) -> float:
    """(1 + rate)^n - 1, accurate for tiny rates."""
    if rate <= -1:
        raise _fail("the rate must be above -100%")
    try:
        return _finite(math.expm1(n * math.log1p(rate)))
    except OverflowError:
        raise _fail("the result is too large") from None


def _pmt(rate: float, n: float, pv: float, fv: float) -> float:
    if n <= 0:
        raise _fail("the number of payments must be above zero")
    g = _growth(rate, n)
    return -(pv + fv) / n if g == 0 else -rate * (pv * (g + 1) + fv) / g


def _pv(rate: float, n: float, pmt: float, fv: float) -> float:
    g = _growth(rate, n)
    return -(fv + pmt * n) if g == 0 else _divide(-(pmt * g / rate + fv), g + 1)


def _fv(rate: float, n: float, pmt: float, pv: float) -> float:
    g = _growth(rate, n)
    return -(pv + pmt * n) if g == 0 else -(pv * (g + 1) + pmt * g / rate)
