from __future__ import annotations

from typing import Any

from session_svc.calculators.model.formats import _places, to_inner


def number_format(fmt: str, value: Any, decimals: int | None = None) -> str:
    if fmt == "date":
        return "d mmm yyyy"
    if fmt == "yes_no" or isinstance(value, (bool, str)):
        return ""
    if decimals is None:
        shown = value if isinstance(value, (int, float)) else 0.0
        decimals = {"percent": 1, "multiple": 2, "currency": 1, "bps": 0}.get(
            fmt, 0 if _places(round(shown, 2)) == 0 else 2
        )
    body = "0" + ("." + "0" * decimals if decimals else "")
    return {"percent": f"{body}%", "multiple": f'{body}"x"', "bps": f'{body}" bps"'}.get(fmt, f"#,##{body}")


def _raw(kind: str, value: Any) -> Any:
    """What an input's own cell holds: 0.05 shown as 5%, and 250 for 250 bps."""
    return float(value) if kind == "bps" else to_inner(kind, value)


def _input_format(inp: dict[str, Any], value: Any) -> str:
    places = _places(float(value)) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0
    return "@" if inp["type"] == "choice" else number_format(inp["type"], value, places)
