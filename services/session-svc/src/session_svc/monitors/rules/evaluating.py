from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from session_svc.monitors.rules.comparing import adopt, comparable, differs
from session_svc.monitors.rules.conditions import DEFAULT_MARGIN, LEVELS, _limit_text, margin_of
from session_svc.monitors.rules.units import ValueProblem
from session_svc.monitors.rules.values import Typed, _apart, parse_value, show


@dataclass(frozen=True)
class Verdict:
    """What one condition says about one new value. ``fire`` means: tell people now."""

    fire: bool
    holds: bool
    state: dict[str, Any]
    before: Typed | None = None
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
                return Verdict(False, False, state, last, limit)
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
            verb = (
                ("was upgraded" if up else "was downgraded")
                if now.kind == "rating"
                else ("rose" if up else "fell")
            )
        elif now.kind == "date":
            verb = "moved"
        since = " since the start" if cond.get("since") == "baseline" else ""
        was, is_now = _apart(before, now)
        return f"{figure} {verb} from {was} to {is_now}{since}{tail}"
    if cond["type"] in ("below", "above") and limit is not None:
        return f"{figure} is {show(now)}, {cond['type']} the {_limit_text(cond, limit)} limit"
    return f"{figure} is now {show(now)}{tail}"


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
    return Typed(
        row["kind"], value, Decimal(row["step"] or 0), row.get("currency"), row.get("shown") or "", fraction
    )
