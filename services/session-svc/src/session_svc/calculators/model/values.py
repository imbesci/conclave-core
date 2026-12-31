from __future__ import annotations

import math
from typing import Any

from session_svc.calculators.model.formats import format_input, tidy
from session_svc.calculators.model.problems import _iso_day, _number


def read_value(inp: dict[str, Any], raw: Any, periods: int) -> Any:
    """A value someone wants to give an input, checked against its type and range. Raises ``ValueError`` with the reason."""
    if inp.get("per_period"):
        if not isinstance(raw, list):
            raw = [raw] * periods
        if len(raw) != periods:
            raise ValueError(f"needs {periods} values, one for each period, not {len(raw)}")
        one = {k: v for k, v in inp.items() if k != "per_period"}
        return [read_value(one, v, periods) for v in raw]
    if isinstance(raw, list):
        raise ValueError("takes one value, not a list; set `per_period` to true to give one for each period")
    kind = inp["type"]
    if kind == "switch":
        if not isinstance(raw, bool):
            raise ValueError("must be true or false")
        return raw
    if kind == "choice":
        options = inp.get("options", [])
        for o in options:
            if isinstance(raw, str) and o.casefold() == raw.strip().casefold():
                return o
        raise ValueError(f"must be one of {', '.join(options[:12])}")
    value = _iso_day(raw) if kind == "date" else _number(raw)
    low, high = inp.get("min"), inp.get("max")
    if low is not None and value < low:
        raise ValueError(
            f"{format_input(inp, value)} is below the smallest allowed value, {format_input(inp, low)}"
        )
    if high is not None and value > high:
        raise ValueError(
            f"{format_input(inp, value)} is above the largest allowed value, {format_input(inp, high)}"
        )
    return value


def _nice(x: float, *, up: bool) -> float:
    """The nearest 1, 2, 2.5 or 5 times a power of ten, at or above ``x`` (or at or below it)."""
    power = 10.0 ** math.floor(math.log10(x))
    steps = [1.0, 2.0, 2.5, 5.0, 10.0]
    lead = x / power
    picked = (
        min(s for s in steps if s >= lead * (1 - 1e-9))
        if up
        else max(s for s in steps if s <= lead * (1 + 1e-9))
    )
    return float(f"{picked * power:.12g}")


def _fill_range(inp: dict[str, Any], values: list[float]) -> None:
    """A slider's ends and step where the author gave none: from zero to about twice the starting value."""
    size = max(abs(v) for v in values) or {"percent": 5.0, "bps": 100.0, "multiple": 5.0}.get(
        inp["type"], 50.0
    )
    top = _nice(2 * size, up=True)
    if "min" not in inp:
        lowest = 0 if min(values) >= 0 else -top
        inp["min"] = tidy(min(lowest, inp["max"] - top) if "max" in inp and inp["max"] <= lowest else lowest)
    if "max" not in inp:
        inp["max"] = tidy(max(top, inp["min"] + top))
    low, high = inp["min"], inp["max"]
    if high > low:
        inp.setdefault("step", tidy(_nice((high - low) / 200, up=False)))


def suggested_ends(inp: dict[str, Any]) -> set[str]:
    """The ends of an input's range that are only the slider's, not a limit its author set.

    An end counts while it is still the one that was filled in. A document from before this was kept says nothing, and
    then every end is a limit.
    """
    filled = inp.get("suggested") or {}
    return {end for end in ("min", "max") if end in filled and inp.get(end) == filled[end]}
