from __future__ import annotations

import re

_PERIODS = {
    "day": "day",
    "days": "day",
    "month": "month",
    "months": "month",
    "mo": "month",
    "mos": "month",
    "year": "year",
    "years": "year",
    "yr": "year",
    "yrs": "year",
}


def period_of(text: str) -> str | None:
    """``day``, ``month`` or ``year`` if ``text`` names one, so "2 years" isn't stored as 2 months."""
    return next((_PERIODS[w] for w in re.findall(r"[a-z]+", text.casefold()) if w in _PERIODS), None)


def periods_in(text: str) -> set[str]:
    """Every time unit named in ``text``."""
    return {_PERIODS[w] for w in re.findall(r"[a-z]+", text.casefold()) if w in _PERIODS}
