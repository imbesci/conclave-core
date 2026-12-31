from __future__ import annotations

from typing import Any

from session_svc.calculators.model.charts import _around
from session_svc.calculators.model.document import Model
from session_svc.calculators.model.formats import MAX_GRID, NUMBER_TYPES
from session_svc.calculators.model.problems import _Check
from session_svc.calculators.model.values import read_value


def _sensitivity(c: _Check, raw: Any, model: Model) -> dict[str, Any] | None:
    f = c.fields(raw, "sensitivity", ("output", "rows", "columns"))
    if f is None:
        return None
    out: dict[str, Any] = {"output": f.get("output")}
    if out["output"] not in model.outputs:
        c.no("sensitivity.output", f"must be one of the outputs: {', '.join(model.outputs)}")
    for side in ("rows", "columns"):
        g = c.fields(f.get(side), f"sensitivity.{side}", ("input", "values"))
        if g is None:
            continue
        inp = model.inputs.get(g.get("input", ""))
        if inp is None or inp.get("per_period"):
            c.no(
                f"sensitivity.{side}.input",
                f"must be an input with one value, not `{str(g.get('input'))[:40]}`",
            )
            continue
        values: list[Any] = []
        if "values" not in g:
            values = (
                inp["options"][:MAX_GRID]
                if inp["type"] == "choice"
                else [False, True]
                if inp["type"] == "switch"
                else (_around(inp) if inp["type"] in NUMBER_TYPES else [])
            )
        for v in c.items(g.get("values"), f"sensitivity.{side}.values", MAX_GRID):
            try:
                value = read_value(inp, v, 0)
            except ValueError as e:
                c.no(f"sensitivity.{side}.values", str(e))
                continue
            if value not in values or isinstance(value, bool) and not any(x is value for x in values):
                values.append(value)
        if len(values) < 2:
            c.no(f"sensitivity.{side}.values", "needs at least two different values")
        out[side] = {"input": inp["name"], "values": values}
    if out.get("rows") and out.get("columns") and out["rows"]["input"] == out["columns"]["input"]:
        c.no("sensitivity", "`rows` and `columns` must use different inputs")
    return out


def _chart(c: _Check, raw: Any, where: str, model: Model) -> dict[str, Any] | None:
    f = c.fields(raw, where, ("title", "type", "over", "show"))
    if f is None:
        return None
    out = {
        "title": c.text(f.get("title"), f"{where}.title", 100),
        "type": c.one_of(f.get("type"), f"{where}.type", ("line", "bar"), "line"),
    }
    over = f.get("over", "periods")
    show = [str(s)[:40] for s in c.items(f.get("show"), f"{where}.show", 6)]
    if not show:
        c.no(f"{where}.show", "needs at least one name")
    if over == "periods":
        if not model.periods:
            c.no(f"{where}.over", "the calculator has no periods; name an input to move along instead")
        for s in show:
            if s not in model.per_period or model.names[s].kind != "number":
                c.no(f"{where}.show", f"`{s}` has no value for each period")
    else:
        inp = model.inputs.get(over) if isinstance(over, str) else None
        if inp is None or inp.get("per_period") or inp["type"] not in NUMBER_TYPES:
            c.no(f"{where}.over", 'must be "periods" or a number input with one value')
        for s in show:
            if s not in model.outputs or model.names[s].kind != "number":
                c.no(f"{where}.show", f"`{s}` is not one of the outputs with a number")
    if not out["title"] and show:
        out["title"] = (
            f"{model.label(show[0])} by {'period' if over == 'periods' else model.label(str(over)).lower()}"
        )
    return {**out, "over": over, "show": show}
