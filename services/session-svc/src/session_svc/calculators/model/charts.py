from __future__ import annotations

from typing import Any

from session_svc.calculators.model.formats import MAX_PERIODS, tidy
from session_svc.calculators.model.problems import _Check
from session_svc.calculators.model.values import _nice


def _periods(c: _Check, raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = {"count": raw}
    f = c.fields(raw, "periods", ("count", "labels"))
    if f is None:
        return None
    labels = [
        c.text(x if isinstance(x, str) else str(x), "periods.labels", 24, required=True)
        for x in c.items(f.get("labels"), "periods.labels", MAX_PERIODS)
    ]
    count = f.get("count", len(labels))
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_PERIODS:
        c.no("periods.count", f"must be a whole number from 1 to {MAX_PERIODS}")
        return None
    if labels and len(labels) != count:
        c.no("periods.labels", f"needs {count} labels, not {len(labels)}")
    return {"count": count, "labels": labels or [f"Period {i + 1}" for i in range(count)]}


def _around(inp: dict[str, Any]) -> list[float]:
    """Five values around an input's starting value, inside its range."""
    middle, low, high = inp["default"], inp["min"], inp["max"]
    step = _nice((high - low) / 10, up=False)
    first = min(max(low, middle - 2 * step), max(low, high - 4 * step))
    return [
        tidy(float(f"{first + i * step:.12g}"))
        for i in range(5)
        if first + i * step <= high * (1 + 1e-12) + 1e-12
    ]
