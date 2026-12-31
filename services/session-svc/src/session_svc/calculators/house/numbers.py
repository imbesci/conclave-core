from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from session_svc.calculators.formula import numbers as formula_language_numbers
from session_svc.calculators.model import formats


@dataclass(frozen=True)
class Number:
    value: float
    step: float
    unit: str
    scale: float | None
    text: str
    start: int
    end: int
    rough: bool = False
    whole: bool = False


_SCALES = {
    "k": 1e3,
    "thousand": 1e3,
    "m": 1e6,
    "mm": 1e6,
    "mn": 1e6,
    "million": 1e6,
    "bn": 1e9,
    "b": 1e9,
    "billion": 1e9,
    "tn": 1e12,
    "trillion": 1e12,
}


_NUMBER = re.compile(
    r"""(?<![\w.,/\#\-–])(?P<neg>\(|[-−–](?=[\d$€£¥]))?\s?
        (?P<cur>US\$|[$€£¥]|(?:USD|EUR|GBP)\s?)?(?P<neg2>[-−])?
        (?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)
        (?:\s?(?P<suf>%|percentage\ points?|per\ ?cent|percent|pp|pts?|bps|bp|basis\ points?|x|times|turns
           |thousand|million|billion|trillion|k|mm|mn|m|bn|b|tn)(?![\w]))?(?![\w]|[.,]\d)""",
    re.IGNORECASE | re.VERBOSE,
)


_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"


_NOT_A_FIGURE_AFTER = re.compile(
    rf"\s?-?\s?(?:years?|yrs?|months?|quarters?|weeks?|days?|hours?|{_MONTH}|(?:st|nd|rd|th))\b",
    re.IGNORECASE,
)


_NOT_A_FIGURE_BEFORE = re.compile(
    rf"(?:\b{_MONTH}|\bfund|\bpage|\bv|\bversion|\bnote|\bsection|\btable|\byear|\bstep|\bcase)\.?\s*$",
    re.IGNORECASE,
)


_ROUGH = re.compile(
    r"(?:\babout|\baround|\bapprox(?:\.|imately)?|\broughly|\bnearly|\balmost|~|≈|\bc\.)\s*$", re.IGNORECASE
)


def numbers(text: str) -> Iterator[Number]:
    for m in _NUMBER.finditer(text):
        raw, suffix = m["num"], (m["suf"] or "").lower()
        whole = "." not in raw
        plain = not (m["cur"] or suffix or "," in raw)
        if plain and whole and 1900 <= int(raw) <= 2199:
            continue
        if (plain or suffix == "m") and _NOT_A_FIGURE_AFTER.match(text[m.end() : m.end() + 14]):
            continue
        if plain and whole and _NOT_A_FIGURE_BEFORE.search(text[max(0, m.start() - 16) : m.start()]):
            continue
        unit = (
            "bps"
            if suffix.startswith(("bp", "basis"))
            else "pct"
            if suffix == "%" or suffix.startswith(("p",))
            else "x"
            if suffix in ("x", "times", "turns")
            else "money"
            if m["cur"] or suffix
            else ""
        )
        negative = bool(m["neg2"] or (m["neg"] and (m["neg"] != "(" or text[m.end() : m.end() + 1] == ")")))
        yield Number(
            value=float(raw.replace(",", "")) * (-1 if negative else 1),
            step=10.0 ** -len(raw.partition(".")[2]),
            unit=unit,
            scale=_SCALES.get(suffix),
            text=m[0].strip().removeprefix("(").strip(),
            start=m.start("cur") if m["cur"] else m.start("num"),
            end=m.end(),
            rough=bool(_ROUGH.search(text[max(0, m.start() - 16) : m.start()])),
            whole=whole and plain,
        )


def _near(stated: float, actual: float, step: float, rough: bool) -> bool:
    a, b = abs(stated), abs(actual)
    slack = step * 0.5000001 + 1e-9 * max(1.0, b)
    return abs(a - b) <= (max(slack, 0.015 * b) if rough else slack)


def agrees(n: Number, result: dict[str, Any]) -> bool:
    """Whether a number as written is this result, at the precision it is written with."""
    value, fmt = result.get("value"), result.get("format")
    if (
        value is None
        or isinstance(value, bool)
        or not isinstance(value, int | float)
        or fmt in ("yes_no", "date")
    ):
        return False
    shown = formats.shown_number(float(value), str(fmt))
    digits = re.search(r"\d(?:[\d,]*)(?:\.(\d+))?", str(result.get("text") or ""))
    actuals = [shown] + (
        [formula_language_numbers.round_half_away(shown, len(digits[1] or ""))] if digits else []
    )

    def hit(factor: float, scale: float = 1.0) -> bool:
        return any(_near(n.value * scale, a * factor, n.step * scale, n.rough) for a in actuals)

    if fmt == "percent":
        return n.unit in ("pct", "") and hit(1.0) or n.unit == "bps" and hit(100.0)
    if fmt == "bps":
        return n.unit in ("bps", "") and hit(1.0) or n.unit == "pct" and hit(0.01)
    if fmt == "multiple":
        return n.unit in ("x", "") and hit(1.0) or n.unit == "pct" and hit(100.0)
    unit = str(result.get("unit") or "")
    word = re.search(
        r"(?:^|[^a-z])(k|thousand|mm|mn|m|million|bn|b|billion|tn|trillion)$", unit.strip().lower()
    )
    own = _SCALES[word[1]] if word else None
    if n.unit == "pct":
        return "%" in unit and hit(1.0)
    if n.scale is None:
        return hit(1.0) or (own is not None and hit(own))
    return any(hit(f, n.scale) for f in ([own] if own else [1.0, 1e3, 1e6, 1e9]))


def _kinds(calc_outputs: Iterable[dict[str, Any]]) -> set[str]:
    return {str(o.get("format")) for o in calc_outputs} - {"yes_no", "date"}


def _fits(n: Number, kinds: set[str], *, table: bool) -> bool:
    """Whether a number can be this kind of figure at all: '45%' is not a covenant headroom in dollars."""
    if n.unit == "pct":
        return bool(kinds & {"percent", "bps", "number"})
    if n.unit == "bps":
        return bool(kinds & {"percent", "bps"})
    if n.unit == "x":
        return bool(kinds & {"multiple", "number"})
    if n.unit == "money":
        return bool(kinds & {"currency", "number"})
    return table or not n.whole or bool(kinds & {"number"})
