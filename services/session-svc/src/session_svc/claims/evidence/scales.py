"""Deterministic checks that a quote, figure or date really is in the source it cites.

Every feature that shows a citation (review grids, verified answers, monitors) uses this, so "supported" means the same
thing everywhere. No model is involved: a model may propose a quote, but this decides whether the source contains it.
"""

from __future__ import annotations

from typing import Literal

QuoteMatch = Literal["exact", "close", "missing", "no_source"]


_SCALES = {
    "k": 3,
    "thousand": 3,
    "m": 6,
    "mm": 6,
    "mn": 6,
    "million": 6,
    "b": 9,
    "bn": 9,
    "billion": 9,
    "t": 12,
    "tn": 12,
    "trillion": 12,
}


_HEADER_SCALES = {
    **_SCALES,
    "000": 3,
    "000s": 3,
    "'000": 3,
    "'000s": 3,
    "thousands": 3,
    "millions": 6,
    "billions": 9,
    "trillions": 12,
}


_UNIT = r"""%|percent(?:age\spoints?)?\b|per\s?cent\b|ppts?\b|pp\b|bps\b|basis\spoints?\b|x\b|times\b|turns?\b
            |(?:thousand|million|billion|trillion|mm|mn|bn|tn|[kmbt])\b
            |pence\b|cents?\b|¢|(?<=\d)(?-i:[pc])\b"""


_MINOR_UNITS = {"p": "GBP", "pence": "GBP", "¢": "USD", "cents": "USD", "cent": "CENT", "c": "CENT"}


_MINOR_SCALE = -2


_CURRENCY_CODES = (
    r"USD|EUR|GBP|CHF|JPY|CAD|AUD|SGD|HKD|NZD|SEK|NOK|DKK"
    r"|(?-i:INR|CNY|RMB|CNH|BRL|KRW|MXN|ZAR|PLN|TWD|AED|SAR|ILS|RUB|TRY|THB|IDR|MYR|PHP|VND|CZK|HUF|CLP|COP|ARS|NGN|KWD|QAR)"
)


_CURRENCY_SIGNS = r"£¥฿৳\u20a0-\u20cf"


_CURRENCY = (
    rf"(?:(?<![A-Za-z])(?=[A-Za-z]{{1,4}}\$)(?:USD|CAD|AUD|HKD|NZD|SGD|US|CA|AU|HK|NZ|SG|[CAS]|Mex|(?-i:[A-Z]{{1,3}})))?\$"
    rf"|[{_CURRENCY_SIGNS}]|(?<![A-Za-z])(?=[A-Za-zł]{{2,3}}(?![A-Za-z]))(?:{_CURRENCY_CODES}|(?-i:[Kk]r|z[łl]|Rs|GBX)\.?)"
)
