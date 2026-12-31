from __future__ import annotations

import re
from decimal import Decimal

from session_svc.claims.evidence.figures import figures_in
from session_svc.grids.questions.currencies import _wrong_currency_reason, unit_currency, unit_scale
from session_svc.grids.questions.periods import period_of


def _parse_number(text: str, unit: str, *, first: bool = False) -> float:
    figures = figures_in(text)
    if not figures:
        raise ValueError("write a number")
    if len(figures) > 1 and not first:
        raise ValueError("write a single number")
    f = figures[0]
    if first and re.match(r",\d{1,2}(?!\d)", text[f.end :]):
        raise ValueError("write the number with a decimal point")
    theirs, ours = period_of(text), period_of(unit)
    if theirs and ours and theirs != ours:
        factor = {("year", "month"): Decimal(12), ("month", "year"): 1 / Decimal(12)}.get((theirs, ours))
        if factor is None:
            raise ValueError(f"write the number in {unit}")
        return float(f.value * factor)
    ours_cur = unit_currency(unit)
    if ours_cur and f.currency and f.currency != ours_cur:
        raise ValueError(_wrong_currency_reason(unit, ours_cur, f.currency))
    kind, scale = unit_scale(unit)
    if f.has_currency and kind != "amount" and unit:
        raise ValueError(f"write the number in {unit}")
    if not f.has_unit:
        full = kind == "amount" and scale >= 1_000_000 and abs(f.value) >= 1_000_000
        value = f.value / scale if full else f.value
    elif f.kind != kind:
        if f.kind != "amount" and unit:
            raise ValueError(f"write the number in {unit}")
        value = f.value
    else:
        value = f.value / scale
    if abs(value) >= Decimal("1e15"):
        raise ValueError("that number is too large")
    return float(value)
