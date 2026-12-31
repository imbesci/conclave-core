from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from session_svc.claims.evidence.figures import fold_width

_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]


_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?"
    r"|nov(?:ember)?|dec(?:ember)?)\.?"
)


_YEAR = r"(?:19|20)\d\d"


_ORDINALS = {"first": 1, "second": 2, "third": 3, "fourth": 4}


_DATE_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (
        rf"\b(?P<y>{_YEAR})-(?P<mm>0[1-9]|1[0-2])-(?P<d>0[1-9]|[12]\d|3[01])(?!\d)",
        rf"\b(?P<d>\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?(?P<m>{_MONTH})(?:,?\s+(?P<y>{_YEAR}))?(?!\w)",
        rf"\b(?P<m>{_MONTH})\s+(?P<d>\d{{1,2}})(?:st|nd|rd|th)?(?:,?\s+(?P<y>{_YEAR}))?(?![\w%]|\.\d)",
        rf"\b(?P<m>{_MONTH}),?\s+(?P<y>{_YEAR})\b",
        rf"\b(?P<a>\d{{1,2}})[/.](?P<b>\d{{1,2}})[/.](?P<y>{_YEAR})\b",
        rf"\bQ(?P<q>[1-4])(?:[\s-]*(?:of\s+)?(?:FY\s?)?['’]?(?P<y>{_YEAR}|\d\d(?![\d.,%\w])))?(?!\w)",
        rf"\b(?P<q>[1-4])Q\s?['’]?(?P<y>{_YEAR}|\d\d)?(?!\w)",
        rf"\b(?P<qw>first|second|third|fourth)[\s-]+quarter(?:\s+(?:of\s+)?(?:fiscal\s+)?(?P<y>{_YEAR}))?\b",
        rf"\bH(?P<h>[12])(?:[\s-]*(?:of\s+)?['’]?(?P<y>{_YEAR}|\d\d(?![\d.,%\w])))?(?!\w)",
        rf"\b(?P<h>[12])H\s?['’]?(?P<y>{_YEAR}|\d\d)?(?!\w)",
        rf"\b(?:FY\s?['’]?|fiscal\s+(?:year\s+)?)(?P<y>{_YEAR}|\d\d)\b",
        rf"(?<![\w.,$€£¥#-])(?P<y>{_YEAR})(?![\d%]|,\d|\.\d|\s?(?:x|bps|[kmb]n?|million|billion|percent)\b)",
    )
]


@dataclass(frozen=True)
class DateMention:
    """A date as precisely as it was written: a day, a month, a quarter, a half or just a year."""

    year: int | None = None
    half: int | None = None
    quarter: int | None = None
    month: int | None = None
    day: int | None = None
    raw: str = field(default="", compare=False)
    either_order: bool = field(default=False, compare=False)
    start: int = field(default=-1, compare=False)
    end: int = field(default=-1, compare=False)


def dates_in(text: str) -> list[DateMention]:
    text = fold_width(text)
    taken = [False] * len(text)
    out: list[DateMention] = []
    for rx in _DATE_RES:
        for m in rx.finditer(text):
            if any(taken[m.start() : m.end()]):
                continue
            g = m.groupdict()
            year = int(g["y"]) if g.get("y") else None
            if year is not None and year < 100:
                year += 2000
            month = (
                _MONTHS.index(g["m"][:3].casefold()) + 1
                if g.get("m")
                else int(g["mm"])
                if g.get("mm")
                else None
            )
            day = int(g["d"]) if g.get("d") else None
            either = False
            if g.get("a"):
                a, b = int(g["a"]), int(g["b"])
                day, month, either = (a, b, a <= 12 and b <= 12 and a != b) if b <= 12 else (b, a, False)
            if (day is not None and not 1 <= day <= 31) or (month is not None and not 1 <= month <= 12):
                continue
            quarter = int(g["q"]) if g.get("q") else _ORDINALS.get((g.get("qw") or "").casefold())
            half = int(g["h"]) if g.get("h") else None
            taken[m.start() : m.end()] = [True] * (m.end() - m.start())
            out.append(DateMention(year, half, quarter, month, day, m[0].strip(), either, m.start(), m.end()))
    return sorted(out, key=lambda d: d.start)


def matching_dates(claim: DateMention, dates: Iterable[DateMention]) -> list[DateMention]:
    """The ``dates`` that are at least as precise as ``claim`` and agree with it: "Q2 2027" supports "2027"."""

    def same(c: DateMention, d: DateMention) -> bool:
        return all(
            getattr(c, part) is None or getattr(c, part) == getattr(d, part)
            for part in ("year", "half", "quarter", "month", "day")
        )

    def swap(d: DateMention) -> DateMention:
        return replace(d, day=d.month, month=d.day)

    return [
        d
        for d in dates
        if same(claim, d)
        or (d.either_order and same(claim, swap(d)))
        or (claim.either_order and same(swap(claim), d))
    ]


def date_supported(claim: DateMention, source: str) -> bool:
    return bool(matching_dates(claim, dates_in(source)))
