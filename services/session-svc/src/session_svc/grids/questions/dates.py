from __future__ import annotations

import datetime as dt
import re
from decimal import Decimal
from typing import Any

from session_svc.grids.questions.currencies import _DISPLAY_CUR_PREFIX_RE
from session_svc.grids.questions.numbers import _parse_number

MAX_LIST_ITEMS = 40


MAX_TEXT = 2_000


_MONTHS = {
    m: i
    for i, names in enumerate(
        (
            "jan january",
            "feb february",
            "mar march",
            "apr april",
            "may",
            "jun june",
            "jul july",
            "aug august",
            "sep sept september",
            "oct october",
            "nov november",
            "dec december",
        ),
        1,
    )
    for m in names.split()
}


_MONTH = "(?P<mon>" + "|".join(sorted(_MONTHS, key=len, reverse=True)) + r")\b\.?"


_DATE_RES = [
    re.compile(r"\b(?P<y>\d{4})-(?P<m>\d{1,2})(?:-(?P<d>\d{1,2}))?\b"),
    re.compile(
        rf"\b(?P<d>\d{{1,2}})(?:st|nd|rd|th)?(?:\s+day)?(?:\s+of)?[\s-]+{_MONTH},?[\s-]+(?P<y>\d{{4}}|\d{{2}})\b",
        re.IGNORECASE,
    ),
    re.compile(rf"\b{_MONTH}\s*(?P<d>\d{{1,2}})(?:st|nd|rd|th)?,?\s+(?P<y>\d{{4}})\b", re.IGNORECASE),
    re.compile(rf"\b{_MONTH},?[\s-]*(?:of\s+)?(?P<y>\d{{4}})\b", re.IGNORECASE),
    re.compile(r"\b(?P<a>\d{1,2})[/.](?P<b>\d{1,2})[/.](?P<y>\d{4}|\d{2})\b"),
]


def dates_in(text: str) -> set[str]:
    """Every date written in ``text``, as ``YYYY-MM-DD`` or ``YYYY-MM``. 03/04/2024 could be either order, so it is both."""
    out: set[str] = set()
    for pattern in _DATE_RES:
        for m in pattern.finditer(text):
            g = m.groupdict()
            year = int(g["y"]) + (2000 if len(g["y"]) == 2 else 0)
            if g.get("a"):
                pairs = [(int(g["a"]), int(g["b"])), (int(g["b"]), int(g["a"]))]
            else:
                month = _MONTHS[g["mon"].casefold()] if g.get("mon") else int(g["m"])
                pairs = [(month, int(g["d"]) if g.get("d") else 0)]
            for month, day in pairs:
                if day == 0 and 1 <= month <= 12:
                    out.add(f"{year:04d}-{month:02d}")
                else:
                    try:
                        out.add(dt.date(year, month, day).isoformat())
                    except ValueError:
                        continue
    return {d for d in out if len(d) == 10 or not any(o != d and o.startswith(d) for o in out)}


def _parse_date(text: str) -> str:
    if re.fullmatch(r"\d{4}", text):
        return text
    found = dates_in(text)
    if len(found) != 1:
        raise ValueError("write a date such as 2027-06-30")
    return found.pop()


def parse_answer(
    raw: Any, answer_type: str, unit: str = "", options: list[str] | None = None, *, lenient: bool = False
) -> Any:
    """The typed value for what someone wrote, or ``ValueError`` saying what to write instead.

    ``lenient`` takes the first number of several, for an agent that adds a remark after it.
    """
    if answer_type == "list":
        parts = raw if isinstance(raw, list) else re.split(r"\n|;", str(raw or ""))
        items = [re.sub(r"^\s*(?:[-*•]|\d+[.)])\s+", "", str(p)).strip()[:400] for p in parts]
        items = list(dict.fromkeys(i for i in items if i))[:MAX_LIST_ITEMS]
        if not items:
            raise ValueError("write at least one item")
        return items
    text = (
        str("yes" if raw is True else "no" if raw is False else "" if raw is None else raw)
        .replace("\x00", "")
        .strip()
    )
    if not text:
        raise ValueError("write an answer")
    if answer_type == "number":
        return _parse_number(text, unit, first=lenient)
    if answer_type == "date":
        return _parse_date(text)
    if answer_type == "yes_no":
        first = re.match(r"(yes|y|true|no|n|false)(?![\w/]|\s*/)", text.casefold())
        if first:
            return first[1] in ("yes", "y", "true")
        raise ValueError("answer yes or no")
    if answer_type == "choice":
        for option in options or []:
            if option.casefold() == text.casefold():
                return option
        raise ValueError("pick one of: " + ", ".join(options or []))
    return text[:MAX_TEXT]


def display_value(value: Any, answer_type: str, unit: str = "") -> str:
    """How a value reads in a cell: ``4.5x``, ``$250m``, ``30 Jun 2027``, ``Yes``."""
    if value is None:
        return "Not stated"
    if answer_type == "number":
        n = f"{Decimal(str(value)):,f}"
        n = n.rstrip("0").rstrip(".") if "." in n else n
        prefix = _DISPLAY_CUR_PREFIX_RE.match(unit or "")
        symbol, rest = (prefix[1], unit[prefix.end() :].strip()) if prefix else ("", unit)
        sign, n = ("-", n[1:]) if n.startswith("-") else ("", n)
        joined = rest if not rest or rest in ("%", "x") or (symbol and len(rest) <= 2) else f" {rest}"
        return f"{sign}{symbol}{n}{joined}"
    if answer_type == "date":
        parts = [int(p) for p in str(value).split("-")]
        if len(parts) == 3:
            d = dt.date(*parts)
            return f"{d.day} {d:%b %Y}"
        return f"{dt.date(parts[0], parts[1], 1):%b %Y}" if len(parts) == 2 else str(value)
    if answer_type == "yes_no":
        return "Yes" if value else "No"
    if answer_type == "list":
        return "; ".join(str(v) for v in value)
    return str(value)


def rule_flag(rule: dict | None, stated: bool, value: Any, column: dict) -> str:
    """Why the column's rule flags this value, or an empty string."""
    if not rule:
        return ""
    when, limit, note = rule["when"], rule.get("value", ""), (rule.get("note") or "").strip()
    shown = limit
    hit = False
    if when == "not_stated":
        hit = not stated
    elif stated and value is not None:
        if when == "contains":
            hay = " ".join(value) if isinstance(value, list) else str(value)
            hit = limit.strip().casefold() in hay.casefold()
        else:
            kind, unit = column["answer_type"], column.get("unit") or ""
            target = parse_answer(limit, kind, unit, column.get("options") or [])
            shown = display_value(target, kind, unit)
            width = min(len(str(value)), len(str(target)))
            hit = {
                "above": lambda: value > target,
                "below": lambda: value < target,
                "before": lambda: str(value)[:width] < str(target)[:width],
                "after": lambda: str(value)[:width] > str(target)[:width],
                "is": lambda: value == target,
                "is_not": lambda: value != target,
            }[when]()
    if not hit:
        return ""
    says = {
        "above": f"Above {shown}",
        "below": f"Below {shown}",
        "before": f"Before {shown}",
        "after": f"After {shown}",
        "is": f"The answer is {shown}",
        "is_not": f"The answer isn't {shown}",
        "contains": f"Mentions “{shown}”",
        "not_stated": "Not stated in the document",
    }[when]
    return f"{says}. {note}" if note else says
