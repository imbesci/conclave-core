from __future__ import annotations

from decimal import Decimal
from typing import Any

from session_svc.monitors.rules.comparing import comparable
from session_svc.monitors.rules.units import NUMERIC, Kind, ValueProblem
from session_svc.monitors.rules.values import Typed, parse_value, show

LEVELS = ("below", "above", "crosses")


TYPES = (*LEVELS, "change", "becomes", "any_change", "new_document")


DEFAULT_MARGIN = Decimal("0.02")


def clean_condition(raw: dict[str, Any]) -> dict[str, Any]:
    """Check one condition and return it as stored. Raises ``ValueProblem`` with something a person can act on."""
    kind = raw.get("type")
    if kind not in TYPES:
        raise ValueProblem(f"a condition must be one of: {', '.join(TYPES)}")
    out: dict[str, Any] = {
        "type": kind,
        "subject": raw.get("subject") or None,
        "figure": raw.get("figure") or None,
    }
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


def limit_kind(cond: dict[str, Any]) -> Kind | None:
    """What sort of value the condition compares with: "90%" is a percent, "0.9" a number. ``None`` if it has none."""
    if cond["type"] == "change" and cond.get("relative"):
        return None
    text = cond.get("limit") or cond.get("by") or cond.get("value")
    return parse_value(text).kind if text else None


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
        return (
            show(parse_value(text))
            if not text.casefold().endswith(("bps", "bp", "points", "point"))
            else text
        )
    except ValueProblem:
        return text


def _limit_text(cond: dict[str, Any], limit: Typed) -> str:
    """The limit as the person wrote it, with the figure's unit if they left it out."""
    return _shown_limit(cond["limit"]) if parse_value(cond["limit"]).kind == limit.kind else show(limit)
