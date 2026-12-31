from __future__ import annotations

from session_svc.claims.evidence.tables import normalize
from session_svc.monitors.rules.units import ValueProblem
from session_svc.monitors.rules.values import Typed, show


def comparable(a: Typed, b: Typed) -> None:
    """Raise ``ValueProblem`` unless the two are the same sort of thing. A missing currency matches any."""
    if a.kind == b.kind:
        if a.currency and b.currency and a.currency != b.currency:
            raise ValueProblem(f"{show(a)} and {show(b)} are in different currencies")
        return
    if {a.kind, b.kind} == {"number", "amount"} and not (a.currency and b.currency):
        return
    names = {
        "percent": "a percentage",
        "multiple": "a multiple",
        "amount": "an amount of money",
        "number": "a plain number",
        "rating": "a rating",
        "date": "a date",
        "text": "text",
    }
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
        raise ValueProblem(
            f"the limit “{limit.text}” needs a unit, such as 90%, because the figure is {show(value)}"
        )
    if limit.kind == "number" and value.kind in ("percent", "multiple"):
        return Typed(value.kind, limit.value, limit.step, None, limit.text)
    if (
        limit.kind == "number"
        and value.kind == "amount"
        and limit.value is not None
        and value.value is not None
    ):
        raise ValueProblem(f"the limit “{limit.text}” needs a unit, because the figure is {show(value)}")
    return limit
