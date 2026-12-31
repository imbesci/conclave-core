"""What a monitor compares, and when that is worth telling someone. Rules only: no model decides whether to alert.

A figure is read as a typed value ("9.1%", "$182m", "4.1x", "BB-", "30 September 2026"), so 9.1% is never compared with
$9.1m, and "4.1x" isn't a change from "4.08x". A condition is told once when it becomes true and again only after it has
clearly stopped being true.
"""

from __future__ import annotations

import calendar
import re
from datetime import date
from typing import Literal

Kind = Literal["percent", "multiple", "amount", "number", "rating", "date", "text"]


NUMERIC = ("percent", "multiple", "amount", "number")


_SP = [
    "AAA", "AA+", "AA", "AA-", "A+", "A", "A-", "BBB+", "BBB", "BBB-", "BB+", "BB", "BB-", "B+", "B", "B-", "CCC+",
    "CCC", "CCC-", "CC", "C", "D",
]  # fmt: skip


_MOODYS = [
    "Aaa", "Aa1", "Aa2", "Aa3", "A1", "A2", "A3", "Baa1", "Baa2", "Baa3", "Ba1", "Ba2", "Ba3", "B1", "B2", "B3",
    "Caa1", "Caa2", "Caa3", "Ca", "C",
]  # fmt: skip


_RATINGS = {r: len(_SP) - i for i, r in enumerate(_SP)} | {
    r: len(_SP) - i for i, r in enumerate(_MOODYS) if r not in _SP
}


_CURRENCIES = {
    "$": "USD",
    "US$": "USD",
    "USD$": "USD",
    "€": "EUR",
    "£": "GBP",
    "¥": "JPY",
    "C$": "CAD",
    "CA$": "CAD",
    "CAD$": "CAD",
    "A$": "AUD",
    "AU$": "AUD",
    "AUD$": "AUD",
    "HK$": "HKD",
    "HKD$": "HKD",
    "NZ$": "NZD",
    "NZD$": "NZD",
    "S$": "SGD",
    "SG$": "SGD",
    "SGD$": "SGD",
}


_CODES = ("USD", "EUR", "GBP", "JPY", "CHF", "CAD", "AUD", "SEK", "NOK", "DKK", "SGD", "HKD", "NZD")


_DOLLAR_PREFIXES = "|".join(re.escape(k) for k in sorted(_CURRENCIES, key=len, reverse=True) if len(k) > 1)


_SYMBOL = {"USD": "$", "EUR": "€", "GBP": "£", "JPY": "¥"}


_SCALE_WORDS = {
    "k": 3, "thousand": 3, "thousands": 3, "000s": 3, "m": 6, "mm": 6, "mn": 6, "million": 6, "millions": 6,
    "b": 9, "bn": 9, "billion": 9, "billions": 9, "t": 12, "tn": 12, "trillion": 12,
}  # fmt: skip


_PERCENT_WORDS = ("%", "percent", "per cent", "pct", "percentage", "percentage points")


_MULTIPLE_WORDS = ("x", "multiple", "times", "turns")


_MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


_MONTHS = {name.casefold(): i for i, name in enumerate(_MONTH_NAMES, 1)}


_MONTHS |= {name.casefold(): i for i, name in enumerate(calendar.month_name) if name}


_MONTHS["sept"] = 9


class ValueProblem(ValueError):
    """Two values that can't be compared, or a limit that can't be read. The message is for people."""


def parse_date(text: str) -> date | None:
    """A date as people and records write it. Quarters and fiscal years stand for their last day."""
    t = re.sub(r"\s+", " ", (text or "").strip().rstrip(".")).casefold()
    t = re.sub(r"^(as of|as at|on|at)\s+", "", t)
    try:
        if m := re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})(?:[t ].*)?", t):
            return date(int(m[1]), int(m[2]), int(m[3]))
        if m := re.fullmatch(r"(\d{1,2})(?:st|nd|rd|th)? ([a-z]+)\.?,? (\d{4})", t):
            return date(int(m[3]), _MONTHS[m[2]], int(m[1]))
        if m := re.fullmatch(r"([a-z]+)\.? (\d{1,2})(?:st|nd|rd|th)?,? (\d{4})", t):
            return date(int(m[3]), _MONTHS[m[1]], int(m[2]))
        if m := re.fullmatch(r"([a-z]+)\.? (\d{4})", t):
            return _month_end(int(m[2]), _MONTHS[m[1]])
        if m := re.fullmatch(r"q([1-4])[ ,]*(\d{4})", t) or re.fullmatch(r"(?:q)?([1-4])q ?(\d{4})", t):
            return _month_end(int(m[2]), int(m[1]) * 3)
        if m := re.fullmatch(r"(?:fy|full year|year[- ]end) ?(\d{4})", t):
            return date(int(m[1]), 12, 31)
    except (ValueError, KeyError):
        return None
    return None


def _month_end(year: int, month: int) -> date:
    first_of_next = date(year + month // 12, month % 12 + 1, 1)
    return date.fromordinal(first_of_next.toordinal() - 1)


def is_fraction(unit: str) -> bool:
    """The unit of a source that writes 0.18 for 18%."""
    return (unit or "").strip().strip("()").strip().casefold() in (
        "fraction",
        "fractions",
        "decimal fraction",
    )


def is_percent(unit: str) -> bool:
    return (unit or "").strip().strip("()").strip().casefold() in _PERCENT_WORDS


def is_multiple(unit: str) -> bool:
    return (unit or "").strip().strip("()").strip().casefold() in _MULTIPLE_WORDS
