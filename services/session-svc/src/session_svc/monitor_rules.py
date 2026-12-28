"""What a monitor compares, and when that is worth telling someone. Rules only: no model decides whether to alert.

A figure is read as a typed value ("9.1%", "$182m", "4.1x", "BB-", "30 September 2026"), so 9.1% is never compared with
$9.1m, and "4.1x" isn't a change from "4.08x". A condition is told once when it becomes true and again only after it has
clearly stopped being true.
"""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass, replace
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from .evidence import figures_in, normalize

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
# Higher is better, on one scale for both agencies' letters.
_RATINGS = {r: len(_SP) - i for i, r in enumerate(_SP)} | {
    r: len(_SP) - i for i, r in enumerate(_MOODYS) if r not in _SP
}
_CURRENCIES = {
    "$": "USD", "US$": "USD", "USD$": "USD",
    "€": "EUR", "£": "GBP", "¥": "JPY",
    "C$": "CAD", "CA$": "CAD", "CAD$": "CAD",
    "A$": "AUD", "AU$": "AUD", "AUD$": "AUD",
    "HK$": "HKD", "HKD$": "HKD",
    "NZ$": "NZD", "NZD$": "NZD",
    "S$": "SGD", "SG$": "SGD", "SGD$": "SGD",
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


@dataclass(frozen=True)
class Typed:
    """One value as read. ``step`` is how precisely it was written, so roundings aren't mistaken for changes."""

    kind: Kind
    value: Decimal | None = None
    step: Decimal = Decimal(0)
    currency: str | None = None
    text: str = ""
    fraction: bool = False  # the source writes 0.95 for 95%; ``value`` is the 95

    @property
    def shown(self) -> str:
        return show(self)


class ValueProblem(ValueError):
    """Two values that can't be compared, or a limit that can't be read. The message is for people."""


# ------------------------------------------------------------------ reading values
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
    return (unit or "").strip().strip("()").strip().casefold() in ("fraction", "fractions", "decimal fraction")


def is_percent(unit: str) -> bool:
    return (unit or "").strip().strip("()").strip().casefold() in _PERCENT_WORDS


def is_multiple(unit: str) -> bool:
    return (unit or "").strip().strip("()").strip().casefold() in _MULTIPLE_WORDS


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
        m = re.search(rf"(?<![A-Za-z]){re.escape(sym)}" if sym[0].isalpha() else re.escape(sym), rest, re.IGNORECASE)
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


# Words around a figure that don't change what it is: "~10%", ">=4.5x", "4.5x (pro forma)".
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
    # Only a string that is a number and nothing else is one: "stable since 2024" is text.
    core = _AFTER_VALUE_RE.sub("", _BEFORE_VALUE_RE.sub("", raw))
    core = re.sub(r"(\d)\s*(?:bp|basis point)$", r"\1 bps", core, flags=re.IGNORECASE)
    currency = None
    if m := re.match(rf"^(-?\(?)\s*({_DOLLAR_PREFIXES}|(?:{'|'.join(_CODES)})(?![A-Za-z]))\s*", core, re.IGNORECASE):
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
    fraction = is_fraction(unit) and kind == "amount"  # "18%" is already in percent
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
            if not f.has_unit:  # "$344M" with unit "$M" is already scaled
                value, step = value.scaleb(power), step.scaleb(power)
        currency = currency or unit_currency
    return Typed(kind, value, step, currency if kind == "amount" else None, raw, fraction)


# A calculated fraction has many digits (0.9533333333333333): a ten-thousandth of a percent is kept, and shown.
_FRACTION_STEP = Decimal("0.0001")


def parse_fraction(raw: str) -> Typed:
    """A warehouse number that is written 0.95 for 95%."""
    v = parse_value(raw, "fraction")
    if not v.fraction or v.value is None:
        return v
    return replace(v, value=v.value.quantize(_FRACTION_STEP), step=_FRACTION_STEP)


def read_again_as_fraction(v: Typed, unit: str) -> Typed:
    """A number that was read with ``unit`` although its source writes 0.95 for 95%, read again."""
    assert v.value is not None
    return parse_fraction(format(v.value.scaleb(-_unit(unit)[2]), "f"))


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


# ------------------------------------------------------------------ comparing values
def comparable(a: Typed, b: Typed) -> None:
    """Raise ``ValueProblem`` unless the two are the same sort of thing. A missing currency matches any."""
    if a.kind == b.kind:
        if a.currency and b.currency and a.currency != b.currency:
            raise ValueProblem(f"{show(a)} and {show(b)} are in different currencies")
        return
    if {a.kind, b.kind} == {"number", "amount"} and not (a.currency and b.currency):
        return
    names = {
        "percent": "a percentage", "multiple": "a multiple", "amount": "an amount of money", "number": "a plain number",
        "rating": "a rating", "date": "a date", "text": "text",
    }  # fmt: skip
    raise ValueProblem(f"{show(a)} is {names[a.kind]} but {show(b)} is {names[b.kind]}")


def differs(a: Typed, b: Typed) -> bool:
    """Whether the value changed, not just how precisely it was written ("4.1x" and "4.08x" are the same)."""
    comparable(a, b)
    if a.value is None or b.value is None:
        return normalize(a.text) != normalize(b.text)
    if a.kind in ("rating", "date"):
        return a.value != b.value
    coarse = max(a.step, b.step)
    return abs(a.value - b.value) > (coarse / 2 if a.step != b.step else 0)


def adopt(limit: Typed, value: Typed) -> Typed:
    """A limit typed without a unit takes the figure's own when that can only mean one thing ("10" for headroom in %)."""
    if limit.kind == "number" and value.fraction:
        # "0.9" was meant as the source writes it and "90" as people do; guessing wrong would alert for nothing, or never.
        raise ValueProblem(f"the limit “{limit.text}” needs a unit, such as 90%, because the figure is {show(value)}")
    if limit.kind == "number" and value.kind in ("percent", "multiple"):
        return Typed(value.kind, limit.value, limit.step, None, limit.text)
    if limit.kind == "number" and value.kind == "amount" and limit.value is not None and value.value is not None:
        # "250" for a figure of $182m is almost surely 250 million; guessing wrong would alert for nothing.
        raise ValueProblem(f"the limit “{limit.text}” needs a unit, because the figure is {show(value)}")
    return limit


# ------------------------------------------------------------------ conditions
LEVELS = ("below", "above", "crosses")
TYPES = (*LEVELS, "change", "becomes", "any_change", "new_document")
DEFAULT_MARGIN = Decimal("0.02")  # of the limit


def clean_condition(raw: dict[str, Any]) -> dict[str, Any]:
    """Check one condition and return it as stored. Raises ``ValueProblem`` with something a person can act on."""
    kind = raw.get("type")
    if kind not in TYPES:
        raise ValueProblem(f"a condition must be one of: {', '.join(TYPES)}")
    out: dict[str, Any] = {"type": kind, "subject": raw.get("subject") or None, "figure": raw.get("figure") or None}
    if kind == "new_document":
        out["figure"] = None
        return out
    if kind in LEVELS:
        limit = parse_value(raw.get("limit") or "")
        if limit.value is None:
            raise ValueProblem(f"“{limit.text}” isn't a limit; write something like 10%, 4.5x, $250m or BB-")
        out["limit"] = limit.text
        if raw.get("margin"):
            margin = parse_value(raw["margin"])
            if margin.kind != "number":
                comparable(margin, limit)
            if margin.value is None or margin.value < 0:
                raise ValueProblem("the margin must be zero or more")
            out["margin"] = margin.text
    elif kind == "becomes":
        out["value"] = parse_value(raw.get("value") or "").text
    elif kind == "change":
        by = parse_value(raw.get("by") or "")
        if by.kind not in NUMERIC or not by.value or by.value < 0:
            raise ValueProblem("say how big a change matters, such as 5%, 0.25x or $10m")
        relative = bool(raw.get("relative"))
        if relative and by.kind not in ("percent", "number"):
            raise ValueProblem("a relative change is given in percent, such as 5%")
        out["by"], out["relative"] = by.text, relative
        out["since"] = "baseline" if raw.get("since") == "baseline" else "last"
        out["direction"] = raw.get("direction") if raw.get("direction") in ("up", "down") else "either"
    return out


def without_unit(cond: dict[str, Any]) -> bool:
    """Whether the condition compares with a plain number ("0.9"), so the figure must be one too."""
    if cond["type"] == "change" and cond.get("relative"):
        return False
    text = cond.get("limit") or cond.get("by") or cond.get("value")
    return bool(text) and parse_value(text).kind == "number"


def margin_of(cond: dict[str, Any], limit: Typed) -> Decimal:
    """How far back past the limit a value must go before the condition can be told again."""
    if limit.kind in ("rating", "date") or limit.value is None:
        return Decimal(0)
    if cond.get("margin"):
        m = parse_value(cond["margin"])
        return m.value or Decimal(0)
    return abs(limit.value) * DEFAULT_MARGIN


def describe(cond: dict[str, Any], figure: str = "") -> str:
    """The condition in words: "Covenant headroom is below 10%"."""
    what = figure or "Any figure"
    kind = cond["type"]
    if kind == "new_document":
        return "A new document mentions it"
    if kind == "below":
        return f"{what} is below {_shown_limit(cond['limit'])}"
    if kind == "above":
        return f"{what} is above {_shown_limit(cond['limit'])}"
    if kind == "crosses":
        return f"{what} crosses {_shown_limit(cond['limit'])}"
    if kind == "becomes":
        return f"{what} becomes {cond['value']}"
    if kind == "any_change":
        return f"{what} changes"
    verb = {"up": "rises", "down": "falls"}.get(cond.get("direction", ""), "changes")
    by = _shown_limit(cond["by"])
    if cond.get("relative"):
        by = f"{by.rstrip('%')}% of its value"
    since = "since the start" if cond.get("since") == "baseline" else "since the last check"
    return f"{what} {verb} by {by} or more {since}"


def _shown_limit(text: str) -> str:
    try:
        return show(parse_value(text)) if not text.casefold().endswith(("bps", "bp", "points", "point")) else text
    except ValueProblem:
        return text


def _limit_text(cond: dict[str, Any], limit: Typed) -> str:
    """The limit as the person wrote it, with the figure's unit if they left it out."""
    return _shown_limit(cond["limit"]) if parse_value(cond["limit"]).kind == limit.kind else show(limit)


@dataclass(frozen=True)
class Verdict:
    """What one condition says about one new value. ``fire`` means: tell people now."""

    fire: bool
    holds: bool  # true right now, for marking breaches
    state: dict[str, Any]
    before: Typed | None = None  # what the message compares with
    limit: Typed | None = None


def evaluate(
    cond: dict[str, Any],
    now: Typed,
    *,
    last: Typed | None = None,
    baseline: Typed | None = None,
    state: dict[str, Any] | None = None,
) -> Verdict:
    """Decide by rule. ``state`` is what this condition remembered for this subject and figure."""
    state = dict(state or {})
    kind = cond["type"]
    if kind in LEVELS:
        limit = adopt(parse_value(cond["limit"]), now)
        comparable(now, limit)
        assert now.value is not None and limit.value is not None
        gap = now.value - limit.value
        margin = margin_of(cond, limit)
        if kind == "crosses":
            side = "above" if gap > 0 else "below" if gap < 0 else state.get("side")
            was = state.get("side")
            if was is None or side == was:
                return Verdict(False, False, {**state, "side": side} if side else state, last, limit)
            if state.get("crossed") and abs(gap) < margin:
                return Verdict(False, False, state, last, limit)  # hovering at the line since the last crossing
            return Verdict(True, False, {"side": side, "crossed": True}, last, limit)
        beyond = gap < 0 if kind == "below" else gap > 0
        if beyond:
            return Verdict(not state.get("on"), True, {"on": True}, last, limit)
        still_near = (gap < margin) if kind == "below" else (-gap < margin)
        return Verdict(False, False, {"on": bool(state.get("on") and still_near)}, last, limit)
    if kind == "becomes":
        target = adopt(parse_value(cond["value"]), now)
        same = _same_kind(now, target) and not differs(now, target)
        return Verdict(same and not state.get("on"), same, {"on": same}, last, target)
    if kind == "any_change":
        changed = last is not None and differs(now, last)
        return Verdict(changed, False, {}, last)
    if kind == "change":
        since_start = cond.get("since") == "baseline"
        base = baseline if since_start else last
        if base is None:
            return Verdict(False, False, {}, None)
        comparable(now, base)
        if now.value is None or base.value is None:
            raise ValueProblem(f"{show(now)} isn't a number, so it can't change by an amount")
        by = parse_value(cond["by"])
        assert by.value is not None
        if cond.get("relative"):
            if base.value == 0:
                return Verdict(False, False, {}, base)
            size, need = abs((now.value - base.value) / base.value) * 100, by.value
        else:
            by = adopt(by, now)
            comparable(by, now)
            size, need = abs(now.value - base.value), by.value or Decimal(0)
        up = now.value > base.value
        wrong_way = (cond.get("direction") == "up" and not up) or (cond.get("direction") == "down" and up)
        big = size >= need and differs(now, base) and not wrong_way
        if not since_start:
            return Verdict(big, False, {}, base)
        holding = bool(state.get("on")) and not wrong_way and size >= need * (1 - DEFAULT_MARGIN)
        return Verdict(big and not state.get("on"), big, {"on": big or holding}, base)
    return Verdict(False, False, state)


def _same_kind(a: Typed, b: Typed) -> bool:
    try:
        comparable(a, b)
    except ValueProblem:
        return False
    return True


def headline(figure: str, cond: dict[str, Any], now: Typed, verdict: Verdict) -> str:
    """What changed, in one sentence: "Headroom fell from 12.4% to 9.1% (limit 10%)"."""
    limit = verdict.limit
    before = verdict.before
    moved = before is not None and _same_kind(before, now) and differs(before, now)
    tail = ""
    if cond["type"] in LEVELS and limit is not None:
        tail = f" (limit {_limit_text(cond, limit)})"
    if moved and before is not None:
        verb = "changed"
        if now.value is not None and before.value is not None and now.kind != "date":
            up = now.value > before.value
            verb = ("was upgraded" if up else "was downgraded") if now.kind == "rating" else ("rose" if up else "fell")
        elif now.kind == "date":
            verb = "moved"
        since = " since the start" if cond.get("since") == "baseline" else ""
        was, is_now = _apart(before, now)
        return f"{figure} {verb} from {was} to {is_now}{since}{tail}"
    if cond["type"] in ("below", "above") and limit is not None:
        return f"{figure} is {show(now)}, {cond['type']} the {_limit_text(cond, limit)} limit"
    return f"{figure} is now {show(now)}{tail}"


# ------------------------------------------------------------------ storage
def to_row(v: Typed) -> dict[str, Any]:
    return {"kind": v.kind, "value": v.value, "step": v.step, "currency": v.currency, "shown": show(v)[:300]}


def from_row(row: dict[str, Any]) -> Typed | None:
    """The typed value behind a stored reading, or ``None`` for one that has no value."""
    if row.get("status") != "value" or not row.get("kind"):
        return None
    try:
        value = None if row["value"] is None else Decimal(row["value"])
    except InvalidOperation:
        return None
    fraction = bool((row.get("how") or {}).get("fraction"))
    return Typed(row["kind"], value, Decimal(row["step"] or 0), row.get("currency"), row.get("shown") or "", fraction)
