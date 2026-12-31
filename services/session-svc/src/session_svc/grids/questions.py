"""The questions a review grid asks: their shape, the starter sets, and turning an answer into a typed value.

A person's correction and an agent's answer go through the same ``parse_answer``, so a column of numbers only ever holds
numbers. Values are stored in the column's own unit: 4.5 in a column measured in ``x``, 250 in one measured in ``$m``.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import replace
from decimal import Decimal
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints, model_validator

from session_svc.claims.evidence import _CURRENCY_CODES, _CURRENCY_MAP, Figure, figures_in, matching_figures

AnswerType = Literal["text", "number", "date", "yes_no", "choice", "list"]
Short = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
RULES_FOR: dict[str, set[str]] = {
    "number": {"above", "below", "not_stated"},
    "date": {"before", "after", "not_stated"},
    "yes_no": {"is", "not_stated"},
    "choice": {"is", "is_not", "not_stated"},
    "text": {"contains", "not_stated"},
    "list": {"contains", "not_stated"},
}
MAX_LIST_ITEMS = 40
MAX_TEXT = 2_000
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_control_chars(text: str) -> str:
    """Remove control characters that Excel/XML files cannot hold."""
    return _CONTROL_CHARS.sub("", text)


def _check_no_control_chars(value: Any) -> None:
    if isinstance(value, str):
        if _CONTROL_CHARS.search(value):
            raise ValueError("text can't contain control characters")
    elif isinstance(value, dict):
        for v in value.values():
            _check_no_control_chars(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check_no_control_chars(v)


class FlagRule(BaseModel):
    """When an answer deserves a second look, decided by comparing values, not by a model."""

    when: Literal["above", "below", "before", "after", "is", "is_not", "contains", "not_stated"]
    value: str = Field(default="", max_length=80)
    note: str = Field(default="", max_length=200)

    @model_validator(mode="before")
    @classmethod
    def _no_control_chars(cls, data: Any) -> Any:
        _check_no_control_chars(data)
        return data


class Question(BaseModel):
    title: Short
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    answer_type: AnswerType = "text"
    unit: Annotated[str, StringConstraints(strip_whitespace=True, max_length=20)] = ""
    options: list[Short] = Field(default_factory=list, max_length=20)
    guidance: Annotated[str, StringConstraints(strip_whitespace=True, max_length=600)] = ""
    flag_rule: FlagRule | None = None

    @model_validator(mode="before")
    @classmethod
    def _no_control_chars(cls, data: Any) -> Any:
        _check_no_control_chars(data)
        return data

    @model_validator(mode="after")
    def _fits_together(self) -> Question:
        _check_no_control_chars(self.model_dump())
        self.options = list(dict.fromkeys(self.options)) if self.answer_type == "choice" else []
        if self.answer_type == "choice" and len(self.options) < 2:
            raise ValueError(f"“{self.title}” needs at least two choices")
        if self.answer_type != "number":
            self.unit = ""
        if self.flag_rule:
            check_rule(self.flag_rule, self.title, self.answer_type, self.unit, self.options)
        return self


def check_rule(rule: FlagRule, title: str, answer_type: str, unit: str, options: list[str]) -> None:
    if rule.when not in RULES_FOR[answer_type]:
        raise ValueError(f"The flag rule for “{title}” doesn't fit its kind of answer")
    if rule.when == "not_stated":
        rule.value = ""
    elif rule.when in ("above", "below", "before", "after", "is", "is_not"):
        try:
            parse_answer(rule.value, answer_type, unit, options)
        except ValueError as exc:
            raise ValueError(f"The flag rule for “{title}” needs a value: {exc}") from exc
    elif not rule.value.strip():
        raise ValueError(f"The flag rule for “{title}” needs a word to look for")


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


def _parse_number(text: str, unit: str, *, first: bool = False) -> float:
    figures = figures_in(text)
    if not figures:
        raise ValueError("write a number")
    if len(figures) > 1 and not first:
        raise ValueError("write a single number")
    f = figures[0]
    if first and re.match(r",\d{1,2}(?!\d)", text[f.end :]):
        raise ValueError("write the number with a decimal point")
    theirs, ours = period_of(text), period_of(unit)
    if theirs and ours and theirs != ours:
        factor = {("year", "month"): Decimal(12), ("month", "year"): 1 / Decimal(12)}.get((theirs, ours))
        if factor is None:
            raise ValueError(f"write the number in {unit}")
        return float(f.value * factor)
    ours_cur = unit_currency(unit)
    if ours_cur and f.currency and f.currency != ours_cur:
        raise ValueError(_wrong_currency_reason(unit, ours_cur, f.currency))
    kind, scale = unit_scale(unit)
    if f.has_currency and kind != "amount" and unit:
        raise ValueError(f"write the number in {unit}")
    if not f.has_unit:
        full = kind == "amount" and scale >= 1_000_000 and abs(f.value) >= 1_000_000
        value = f.value / scale if full else f.value
    elif f.kind != kind:
        if f.kind != "amount" and unit:
            raise ValueError(f"write the number in {unit}")
        value = f.value
    else:
        value = f.value / scale
    if abs(value) >= Decimal("1e15"):
        raise ValueError("that number is too large")
    return float(value)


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


def _q(
    title: str,
    question: str,
    answer_type: str = "text",
    unit: str = "",
    *,
    options=(),
    guidance="",
    rule=None,
) -> dict:
    return Question(
        title=title,
        question=question,
        answer_type=answer_type,
        unit=unit,
        options=list(options),
        guidance=guidance,
        flag_rule=dict(zip(("when", "value", "note"), rule, strict=False)) if rule else None,
    ).model_dump()


STARTER_SETS: list[dict[str, Any]] = [
    {
        "set_id": "starter-credit-agreement",
        "name": "Credit agreement terms",
        "description": "Parties, size, pricing, covenants and the terms lenders argue about.",
        "questions": [
            _q("Borrower", "Who is the borrower? Give its full legal name."),
            _q("Agreement date", "What is the date of the agreement?", "date"),
            _q(
                "Facility size",
                "What is the total amount of all commitments under the agreement?",
                "number",
                "$m",
            ),
            _q("Facilities", "Which facilities does it provide, with the amount of each?", "list"),
            _q(
                "Maturity",
                "When does the term loan mature? If there is no term loan, when does the main facility mature?",
                "date",
            ),
            _q(
                "Margin",
                "What margin over the reference rate applies at closing?",
                "number",
                "bps",
                guidance="If pricing steps with leverage, give the margin that applies at closing.",
            ),
            _q("Rate floor", "What is the reference rate floor?", "number", "%"),
            _q(
                "Leverage covenant",
                "What is the maximum leverage ratio the borrower must maintain at closing?",
                "number",
                "x",
                guidance="Give the first test level if it steps down.",
                rule=("above", "6", "High for a maintenance test."),
            ),
            _q(
                "Coverage covenant",
                "What is the minimum interest coverage ratio the borrower must maintain?",
                "number",
                "x",
            ),
            _q(
                "Covenant type",
                "Do the financial covenants always apply, or only when the revolver is drawn past a threshold?",
                "choice",
                options=("Always tested", "Springing", "None"),
                rule=("is", "None", "There is no financial covenant."),
            ),
            _q("Equity cure", "May the owners cure a covenant breach with new equity? Say how often if so."),
            _q(
                "EBITDA add-backs",
                "Is there a cap on cost savings and synergies added back to EBITDA?",
                "yes_no",
                rule=("is", "No", "Add-backs are uncapped."),
            ),
            _q("Change of control", "What happens on a change of control?"),
            _q("Governing law", "Which law governs the agreement?"),
        ],
    },
    {
        "set_id": "starter-nda",
        "name": "NDA review",
        "description": "Who is bound, for how long, and the terms that usually need changing.",
        "questions": [
            _q("Counterparty", "Who is the other party to the agreement?"),
            _q("Effective date", "What is the effective date?", "date"),
            _q(
                "Mutual",
                "Do the confidentiality obligations bind both parties?",
                "yes_no",
                rule=("is", "No", "Only one side is bound."),
            ),
            _q(
                "Term",
                "How long do the confidentiality obligations last, in months?",
                "number",
                "months",
                rule=("above", "24", "Longer than two years."),
            ),
            _q("Non-solicit", "Is there a restriction on hiring or soliciting employees? Give its length."),
            _q(
                "Standstill",
                "Is there a standstill on buying the company's securities?",
                "yes_no",
                rule=("is", "Yes", "Check with compliance before trading."),
            ),
            _q("Permitted recipients", "Who may the information be shared with?", "list"),
            _q("Return or destroy", "Must the information be returned or destroyed on request?", "yes_no"),
            _q(
                "Residuals clause",
                "Is there a residuals clause covering information kept in memory?",
                "yes_no",
                rule=("is", "Yes"),
            ),
            _q("Governing law", "Which law governs the agreement?"),
        ],
    },
    {
        "set_id": "starter-financials",
        "name": "Financial statement basics",
        "description": "Headline numbers for the latest full year, ready to compare across companies.",
        "questions": [
            _q("Company", "Which company do the statements cover?"),
            _q("Year end", "What is the end date of the latest full year covered?", "date"),
            _q("Revenue", "What was total revenue for the latest full year?", "number", "$m"),
            _q("Prior revenue", "What was total revenue for the year before?", "number", "$m"),
            _q(
                "EBITDA",
                "What was EBITDA for the latest full year, as the company reports it?",
                "number",
                "$m",
                guidance="Leave it as not stated if the document doesn't give an EBITDA figure. Don't calculate one.",
                rule=("below", "0", "EBITDA is negative."),
            ),
            _q(
                "Net income",
                "What was net income for the latest full year?",
                "number",
                "$m",
                rule=("below", "0", "The company made a loss."),
            ),
            _q("Total debt", "What was total debt at year end?", "number", "$m"),
            _q("Cash", "What were cash and cash equivalents at year end?", "number", "$m"),
            _q(
                "Operating cash flow",
                "What was net cash from operating activities for the latest full year?",
                "number",
                "$m",
                rule=("below", "0", "Operations used cash."),
            ),
            _q(
                "Audit opinion",
                "What kind of audit opinion was given?",
                "choice",
                options=("Unqualified", "Qualified", "Adverse", "Disclaimer", "Not audited"),
                rule=("is_not", "Unqualified"),
            ),
            _q(
                "Going concern",
                "Do the statements or the auditor raise doubt about the company as a going concern?",
                "yes_no",
                rule=("is", "Yes", "Read the auditor's paragraph."),
            ),
        ],
    },
    {
        "set_id": "starter-lease",
        "name": "Lease abstract",
        "description": "The terms of a commercial lease that drive its cost and its end.",
        "questions": [
            _q("Tenant", "Who is the tenant?"),
            _q("Landlord", "Who is the landlord?"),
            _q("Premises", "What is the address of the premises?"),
            _q("Area", "What is the rentable area?", "number", "sq ft"),
            _q("Start date", "When does the term start?", "date"),
            _q("End date", "When does the term end?", "date"),
            _q("Annual rent", "What is the base rent for the first full year?", "number", "$"),
            _q("Rent increases", "How does the rent increase during the term?"),
            _q("Renewal options", "What options does the tenant have to renew?"),
            _q(
                "Early termination",
                "May the tenant end the lease early? Give the conditions.",
                rule=("not_stated", "", "No early exit found."),
            ),
            _q("Security deposit", "How much is the security deposit?", "number", "$"),
            _q("Assignment", "Does the tenant need the landlord's consent to assign or sublet?", "yes_no"),
        ],
    },
]
