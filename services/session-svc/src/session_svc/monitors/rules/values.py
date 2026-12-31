from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import date
from decimal import Decimal
from typing import Any

from session_svc.claims.evidence.figures import figures_in
from session_svc.monitors.rules.units import (
    _CODES,
    _CURRENCIES,
    _DOLLAR_PREFIXES,
    _MONTH_NAMES,
    _MULTIPLE_WORDS,
    _PERCENT_WORDS,
    _RATINGS,
    _SCALE_WORDS,
    _SYMBOL,
    Kind,
    ValueProblem,
    is_fraction,
    parse_date,
)


@dataclass(frozen=True)
class Typed:
    """One value as read. ``step`` is how precisely it was written, so roundings aren't mistaken for changes."""

    kind: Kind
    value: Decimal | None = None
    step: Decimal = Decimal(0)
    currency: str | None = None
    text: str = ""
    fraction: bool = False

    @property
    def shown(self) -> str:
        return show(self)


def _unit(unit: str) -> tuple[Kind | None, str | None, int]:
    """Read a unit written apart from its number ("$M", "USD bn", "%", "bps", "x"): (kind, currency, power of ten)."""
    u = (unit or "").strip().strip("()").strip()
    low = u.casefold()
    if low in ("", "none", "n/a", "number", "count"):
        return None, None, 0
    if low in _PERCENT_WORDS:
        return "percent", None, 0
    if low in ("bp", "bps", "basis points", "basis point"):
        return "percent", None, -2
    if is_fraction(low):
        return "percent", None, 2
    if low in _MULTIPLE_WORDS:
        return "multiple", None, 0
    currency, rest = None, u
    for sym, code in sorted(_CURRENCIES.items(), key=lambda kv: -len(kv[0])):
        m = re.search(
            rf"(?<![A-Za-z]){re.escape(sym)}" if sym[0].isalpha() else re.escape(sym), rest, re.IGNORECASE
        )
        if m:
            currency, rest = code, rest[: m.start()] + " " + rest[m.end() :]
            break
    else:
        if m := re.search(rf"\b({'|'.join(_CODES)})\b", rest, re.IGNORECASE):
            currency, rest = m[1].upper(), rest.replace(m[0], " ")
    word = rest.strip().casefold()
    if word and word not in _SCALE_WORDS:
        raise ValueProblem(f"“{u}” isn't a unit this can compare")
    return "amount", currency, _SCALE_WORDS.get(word, 0)


_BEFORE_VALUE_RE = re.compile(
    r"^(?:~|≈|≃|>=|<=|=<|=>|≥|≤|>|<|=|c\.\s?|ca\.?\s|circa\s|approx\.?\s|approximately\s|about\s|around\s|at (?:least|most)\s)\s*",
    re.IGNORECASE,
)


_AFTER_VALUE_RE = re.compile(
    r"\s*\((?:(?:as\s)?(?:pro[\s-]?forma|est\.?|estimated?|unaudited|audited|adjusted|reported|actual|preliminary|approx\.?"
    r"|rounded|consolidated|forecast|budget(?:ed)?|guidance|annuali[sz]ed|ltm|ttm))\)$",
    re.IGNORECASE,
)


def parse_value(text: Any, unit: str = "") -> Typed:
    """Read one value. Words that are neither a number, a rating nor a date stay text ("Stable", "In compliance")."""
    raw = re.sub(r"\s+", " ", str(text if text is not None else "").replace("−", "-")).strip()
    if not raw:
        raise ValueProblem("there is no value")
    if raw in _RATINGS and not unit:
        return Typed("rating", Decimal(_RATINGS[raw]), Decimal(1), text=raw)
    if d := parse_date(raw):
        return Typed("date", Decimal(d.toordinal()), Decimal(1), text=raw)
    unit_kind, unit_currency, power = _unit(unit)
    core = _AFTER_VALUE_RE.sub("", _BEFORE_VALUE_RE.sub("", raw))
    core = re.sub(r"(\d)\s*(?:bp|basis point)$", r"\1 bps", core, flags=re.IGNORECASE)
    currency = None
    if m := re.match(
        rf"^(-?\(?)\s*({_DOLLAR_PREFIXES}|(?:{'|'.join(_CODES)})(?![A-Za-z]))\s*", core, re.IGNORECASE
    ):
        currency = _CURRENCIES.get(m[2].upper(), m[2].upper())
        core = m[1] + core[m.end() :]
    if m := re.search(rf"(?<![A-Za-z])\s*({'|'.join(_CODES)})$", core, re.IGNORECASE):
        currency, core = m[1].upper(), core[: m.start()]
    if m := re.match(r"^-?\(?\s*([$€£¥])", core):
        currency = _CURRENCIES[m[1]]
    core = re.sub(r"(?<=\d)e[+]?(\d{1,2})$", lambda m: f"e{m[1]}", core, flags=re.IGNORECASE)
    if re.fullmatch(r"-?\d+(?:\.\d+)?e\d{1,2}", core):
        core = format(Decimal(core), "f")
    found = figures_in(core)
    if len(found) != 1 or re.sub(r"[()\s]", "", found[0].raw) != re.sub(r"[()\s]", "", core):
        if unit_kind is not None:
            raise ValueProblem(f"“{raw[:60]}” isn't a number")
        return Typed("text", text=raw[:300])
    f = found[0]
    currency = currency or f.currency or None
    value, step, kind = f.value, f.step, f.kind
    fraction = is_fraction(unit) and kind == "amount"
    if kind == "amount" and not f.has_unit and not f.has_currency and currency is None and unit_kind is None:
        return Typed("number", value, step, text=raw)
    if unit_kind is not None:
        if kind != "amount" and kind != unit_kind:
            raise ValueProblem(f"“{raw}” and the unit “{unit}” don't agree")
        if kind == "amount":
            if unit_kind != "amount" and (f.has_unit or currency):
                raise ValueProblem(f"“{raw}” and the unit “{unit}” don't agree")
            if currency and unit_currency and currency != unit_currency:
                raise ValueProblem(f"“{raw}” and the unit “{unit}” don't agree")
            kind = unit_kind
            if not f.has_unit:
                value, step = value.scaleb(power), step.scaleb(power)
        currency = currency or unit_currency
    return Typed(kind, value, step, currency if kind == "amount" else None, raw, fraction)


_FRACTION_STEP = Decimal("0.0001")


def parse_fraction(raw: str) -> Typed:
    """A warehouse number that is written 0.95 for 95%."""
    v = parse_value(raw, "fraction")
    if not v.fraction or v.value is None:
        return v
    return replace(v, value=v.value.quantize(_FRACTION_STEP), step=_FRACTION_STEP)


def show(v: Typed) -> str:
    """The value as an analyst would write it."""
    if v.kind == "date" and v.value is not None:
        d = date.fromordinal(int(v.value))
        return f"{d.day} {_MONTH_NAMES[d.month - 1]} {d.year}"
    if v.kind in ("rating", "text") or v.value is None:
        return v.text
    if v.kind == "percent":
        text = _plain(v.value, v.step)
        return f"{text.rstrip('0').rstrip('.') if v.fraction and '.' in text else text}%"
    if v.kind == "multiple":
        return f"{_plain(v.value, v.step)}x"
    sign, n, step = ("-" if v.value < 0 else ""), abs(v.value), v.step
    symbol = _SYMBOL.get(v.currency or "", f"{v.currency} " if v.currency else "")
    if v.kind == "amount" or n >= 10_000_000:
        for power, letter in ((12, "tn"), (9, "bn"), (6, "m")):
            if n >= Decimal(1).scaleb(power):
                scaled = n.scaleb(-power)
                places = Decimal("0.01")
                if scaled == scaled.quantize(places) or v.kind == "amount":
                    return f"{sign}{symbol}{_plain(scaled.quantize(places), places)}{letter}"
    return f"{sign}{symbol}{_plain(n, step, group=True)}"


def _exact(v: Typed) -> str:
    """Every digit of an amount, for when two that differ would read the same rounded ("$1.23bn")."""
    if v.kind not in ("amount", "number") or v.value is None:
        return show(v)
    symbol = _SYMBOL.get(v.currency or "", f"{v.currency} " if v.currency else "")
    digits = f"{abs(v.value):,f}"
    digits = digits.rstrip("0").rstrip(".") if "." in digits else digits
    return f"{'-' if v.value < 0 else ''}{symbol}{digits}"


def _apart(a: Typed, b: Typed) -> tuple[str, str]:
    """Both as shown, in full when rounding would hide that they differ."""
    first, second = show(a), show(b)
    return (_exact(a), _exact(b)) if first == second else (first, second)


def _plain(n: Decimal, step: Decimal, *, group: bool = False) -> str:
    places = max(0, -int(step.normalize().as_tuple().exponent)) if step else 0
    text = f"{n:,.{places}f}" if group else f"{n:.{places}f}"
    if places > 1 and step == Decimal("0.01") and "." in text:
        text = text.rstrip("0").rstrip(".")
    return text
