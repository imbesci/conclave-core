from __future__ import annotations

import re
from dataclasses import replace
from decimal import Decimal

from session_svc.claims.evidence.figures import Figure, figures_in, matching_figures
from session_svc.grids.questions.currencies import unit_currency, unit_scale
from session_svc.grids.questions.periods import period_of, periods_in

_ONES = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
]


_TENS = {
    w: (i + 2) * 10
    for i, w in enumerate(["twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"])
}


_WORD = "|".join([*sorted(_ONES, key=len, reverse=True), *_TENS, "hundred"])


_NUMBER_WORDS = re.compile(rf"\b(?:{_WORD})(?:(?:[\s-]+|\s+and\s+)(?:{_WORD}))*\b", re.IGNORECASE)


def spell_out(text: str) -> str:
    """``text`` with numbers written as words added as digits, so "ninety days" supports 90."""

    def digits(m: re.Match[str]) -> str:
        total = 0
        for w in re.findall(r"[a-z]+", m[0].casefold()):
            if w == "hundred":
                total = max(total, 1) * 100
            elif w in _TENS:
                total += _TENS[w]
            elif w in _ONES:
                total += _ONES.index(w)
        return str(total)

    found = [f"{digits(m)}{text[m.end() : m.end() + 14]}" for m in _NUMBER_WORDS.finditer(text)]
    return "\n".join([text, *found]) if found else text


def number_claims(value: float, unit: str, source: str = "") -> list[Figure]:
    """The ways a stored number may be written in ``source``, for ``evidence.figure_supported``."""
    kind, scale = unit_scale(unit)
    n = Decimal(str(value)).normalize()
    plain = f"{n:f}"
    ours, theirs = period_of(unit), periods_in(source)
    if ours == "month" and (not source or "year" in theirs) and n % 3 == 0:
        years = (n / Decimal(12)).normalize()
        return figures_in(plain) + [Figure(years, Decimal("0.01"), "amount", False, False, f"{years:f}")]
    if ours == "year" and (not source or "month" in theirs):
        months = (n * Decimal(12)).normalize()
        if months == months.to_integral_value() or (months * 2) == (months * 2).to_integral_value():
            return figures_in(plain) + [
                Figure(months, Decimal("0.01"), "amount", False, False, f"{months:f}")
            ]
    if kind == "percent":
        out = figures_in(f"{n * scale:f}%")
        if scale == Decimal("0.01"):
            raw = figures_in(plain)
            if raw:
                bps_bare = Figure(raw[0].value, raw[0].step, "bps", True, False, plain)
                if not source or matching_figures(
                    bps_bare, [f for f in figures_in(source) if not f.has_unit and not f.has_currency]
                ):
                    out += [bps_bare]
        return out
    if kind == "multiple":
        return figures_in(f"{plain}x") + figures_in(plain)
    if scale != 1:
        word = {3: "thousand", 6: "million", 9: "billion"}[scale.adjusted()]
        out = figures_in(f"{plain} {word}")
    else:
        out = figures_in(plain)
        if abs(n) >= 1000:
            for power, word in ((3, "thousand"), (6, "million"), (9, "billion")):
                if abs(n) >= Decimal(1).scaleb(power):
                    out += figures_in(f"{n.scaleb(-power):f} {word}")
    cur = unit_currency(unit)
    if cur:
        out = [replace(f, currency=cur, has_currency=True) for f in out]
    return out
