from __future__ import annotations

import re
from decimal import Decimal
from typing import Literal

from session_svc.claims.evidence.currencies import _CURRENCY_MAP
from session_svc.claims.evidence.scales import _CURRENCY_CODES

_UNIT_CUR_RE = re.compile(
    r"(?:(?<![A-Za-z])(?:USD|CAD|AUD|HKD|NZD|SGD|US|CA|AU|HK|NZ|SG|[CAS]))?\$"
    r"|[€£¥]"
    rf"|(?<![A-Za-z])(?:{_CURRENCY_CODES})"
    r"(?=(?:[^A-Za-z]|(?:k|m|mm|mn|b|bn|t|tn|thousands?|millions?|billions?|trillions?)(?![A-Za-z])|$))",
    re.IGNORECASE,
)


_DISPLAY_CUR_PREFIX_RE = re.compile(r"^((?:USD|CAD|AUD|HKD|NZD|SGD|US|CA|AU|HK|NZ|SG|[CAS])?\$|[€£¥])")


def unit_currency(unit: str) -> str:
    """Normalized ISO currency code declared in a column's ``unit`` (e.g. ``$m`` -> ``USD``, ``C$m`` -> ``CAD``), or ``""``."""
    m = _UNIT_CUR_RE.search(unit or "")
    return _CURRENCY_MAP.get(m[0].upper(), "") if m else ""


def unit_scale(unit: str) -> tuple[Literal["amount", "percent", "multiple"], Decimal]:
    """What a column's unit means: ``$m`` is an amount in millions, ``bps`` a percentage in hundredths."""
    stripped = _UNIT_CUR_RE.sub(" ", unit or "")
    u = re.sub(r"[\s.]|\bin\b", "", stripped.casefold())
    if u in ("%", "percent", "pct"):
        return "percent", Decimal(1)
    if u in ("bps", "bp", "basispoints"):
        return "percent", Decimal("0.01")
    if u in ("x", "times"):
        return "multiple", Decimal(1)
    power = {"k": 3, "000": 3, "000s": 3, "thousand": 3, "thousands": 3, "m": 6, "mm": 6, "mn": 6, "million": 6,
             "millions": 6, "bn": 9, "b": 9, "billion": 9, "billions": 9}.get(u, 0)  # fmt: skip
    return "amount", Decimal(1).scaleb(power)


def _wrong_currency_reason(unit: str, ours: str, theirs: str) -> str:
    label = unit if ours in unit.upper() else f"{unit} ({ours})"
    return f"write an amount in {label}, not {theirs}; don't convert between currencies"
