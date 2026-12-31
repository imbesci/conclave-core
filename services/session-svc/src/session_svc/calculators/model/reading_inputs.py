from __future__ import annotations

from itertools import pairwise
from typing import Any

from conclave_contracts import EvidenceRef
from pydantic import ValidationError

from session_svc.calculators.model.formats import (
    _THRESHOLD_RE,
    BIGGEST,
    FORMATS,
    INPUT_TYPES,
    MAX_ROWS,
    NUMBER_TYPES,
    format_input,
    tidy,
)
from session_svc.calculators.model.names import _from_name
from session_svc.calculators.model.problems import _Check, _iso_day, _number
from session_svc.calculators.model.values import _fill_range, read_value

_INPUT_FIELDS = ("name", "label", "type", "default", "min", "max", "step", "unit", "options", "per_period", "group", "note",
                 "source", "set_by", "suggested")  # fmt: skip


def _source(c: _Check, raw: Any, where: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        ref = EvidenceRef.model_validate(raw)
    except ValidationError as e:
        first = e.errors()[0]
        field = ".".join(str(p) for p in first["loc"])
        c.no(
            where,
            f"{field or 'source'}: {first['msg']}; copy server and object_ref from the tool result you read",
        )
        return None
    out = ref.model_dump(mode="json", exclude_none=True)
    for key, value in out.items():
        if isinstance(value, str):
            c.text(value, f"{where}.{key}", 1000, lines=True)
    return out


def _input(c: _Check, raw: Any, where: str, taken: dict[str, str], periods: int) -> dict[str, Any] | None:
    f = c.fields(raw, where, _INPUT_FIELDS)
    if f is None:
        return None
    name = c.name(f.get("name"), where, taken, "another input")
    if not name:
        return None
    where = f"inputs.{name}"
    before = len(c.problems)
    out: dict[str, Any] = {
        "name": name,
        "label": c.text(f.get("label"), f"{where}.label", 80) or _from_name(name),
    }
    kind = out["type"] = c.one_of(f.get("type"), f"{where}.type", INPUT_TYPES, "number")
    unit = c.text(f.get("unit"), f"{where}.unit", 16)
    if unit and kind in ("number", "currency"):
        out["unit"] = unit
    if f.get("per_period"):
        if not periods:
            c.no(where, "has a value for each period, so the calculator needs `periods`")
        elif kind not in (*NUMBER_TYPES, "date"):
            c.no(where, "only numbers and dates can have a value for each period")
        else:
            out["per_period"] = True
    if kind == "choice":
        options: list[str] = []
        for o in c.items(f.get("options"), f"{where}.options", 20):
            word = c.text(o, f"{where}.options", 60, required=True)
            if any(ch in '"*?~' for ch in word):
                c.no(f"{where}.options", "can't contain \" * ? or ~")
            elif word and word.casefold() in (x.casefold() for x in options):
                c.no(f"{where}.options", f"has `{word}` twice")
            elif word:
                options.append(word)
        if len(options) < 2 and len(c.problems) == before:
            c.no(where, "a choice needs at least two `options`")
        out["options"] = options
    elif f.get("options") is not None:
        c.no(where, "only a choice has `options`")
    if "default" not in f:
        c.no(where, "needs a `default`")
    elif len(c.problems) == before:
        try:
            values = read_value(out, f["default"], periods)
        except ValueError as e:
            c.no(f"{where}.default", str(e))
        else:
            for key in ("min", "max", "step"):
                if key in f and kind in (*NUMBER_TYPES, "date"):
                    try:
                        out[key] = _iso_day(f[key]) if kind == "date" and key != "step" else _number(f[key])
                    except ValueError as e:
                        c.no(f"{where}.{key}", str(e))
            if len(c.problems) == before:
                flat = values if isinstance(values, list) else [values]
                if kind in NUMBER_TYPES:
                    was = f["suggested"] if isinstance(f.get("suggested"), dict) else {}
                    kept = {e: out[e] for e in ("min", "max") if e in out and e in was and was[e] == out[e]}
                    if any(v < kept.get("min", v) or v > kept.get("max", v) for v in flat):
                        for e in kept:
                            del out[e]
                        kept = {}
                        out.pop("step", None)
                    given = {e for e in ("min", "max") if e in out and e not in kept}
                    _fill_range(out, flat)
                    if ends := {e: out[e] for e in ("min", "max") if e not in given}:
                        out["suggested"] = ends
                if out.get("step") is not None and out["step"] <= 0:
                    c.no(f"{where}.step", "must be above zero")
                if out.get("min") is not None and out.get("max") is not None and out["min"] >= out["max"]:
                    c.no(where, "`min` must be below `max`")
                else:
                    try:
                        out["default"] = read_value(out, values, periods)
                    except ValueError as e:
                        c.no(f"{where}.default", str(e))
                small = kind == "percent" and any(flat) and all(abs(v) < 1 for v in flat) and out["max"] <= 1
                if small:
                    c.warnings.append(
                        f"{where}: {format_input(out, flat[0])} is less than one percent; write 5 for 5%"
                    )
    for key, limit in (("group", 60), ("note", 400)):
        if text := c.text(f.get(key), f"{where}.{key}", limit):
            out[key] = text
    if source := _source(c, f.get("source"), f"{where}.source"):
        out["source"] = source
    if isinstance(f.get("set_by"), dict):
        out["set_by"] = {k: str(v)[:120] for k, v in f["set_by"].items() if k in ("id", "name")}
    return out


def _table(c: _Check, raw: Any, where: str, taken: dict[str, str]) -> dict[str, Any] | None:
    f = c.fields(
        raw, where, ("name", "label", "keys", "values", "type", "unit", "key_label", "note", "source")
    )
    if f is None:
        return None
    name = c.name(f.get("name"), where, taken, "another table")
    if not name:
        return None
    where = f"tables.{name}"
    out: dict[str, Any] = {
        "name": name,
        "label": c.text(f.get("label"), f"{where}.label", 80) or _from_name(name),
    }
    out["type"] = c.one_of(f.get("type"), f"{where}.type", NUMBER_TYPES, "number")
    keys, values = (
        c.items(f.get("keys"), f"{where}.keys", MAX_ROWS),
        c.items(f.get("values"), f"{where}.values", MAX_ROWS),
    )
    if not keys or len(keys) != len(values):
        c.no(where, "`keys` and `values` must be lists of the same length")
        return None
    out["values"] = [c.number(v, f"{where}.values") for v in values]
    if all(isinstance(k, str) for k in keys):
        out["keys"] = [c.text(k, f"{where}.keys", 60, required=True) for k in keys]
        if len({k.casefold() for k in out["keys"]}) != len(keys):
            c.no(f"{where}.keys", "has the same key twice")
        if any(ch in '"*?~' for k in out["keys"] for ch in k):
            c.no(f"{where}.keys", "can't contain \" * ? or ~")
    else:
        out["keys"] = [c.number(k, f"{where}.keys") for k in keys]
        numbers = [k for k in out["keys"] if k is not None]
        if len(numbers) == len(keys) and any(a >= b for a, b in pairwise(numbers)):
            c.no(
                f"{where}.keys", "must go up from row to row; a lookup uses the last row at or below the key"
            )
    for key, limit in (("unit", 16), ("key_label", 60), ("note", 400)):
        if text := c.text(f.get(key), f"{where}.{key}", limit):
            out[key] = text
    if source := _source(c, f.get("source"), f"{where}.source"):
        out["source"] = source
    return out


def _looks(
    c: _Check, f: dict[str, Any], where: str, out: dict[str, Any], base: dict[str, Any] | None = None
) -> None:
    """How a result is written: its format, unit, decimals and note."""
    base = base or {}
    out["format"] = c.one_of(f.get("format"), f"{where}.format", FORMATS, base.get("format", "number"))
    unit = c.text(f.get("unit"), f"{where}.unit", 16) or (
        base.get("unit", "") if out["format"] == base.get("format") else ""
    )
    if unit and out["format"] in ("number", "currency"):
        out["unit"] = unit
    decimals = c.decimals(f.get("decimals", base.get("decimals")), f"{where}.decimals")
    if decimals is not None:
        out["decimals"] = decimals
    if note := c.text(f.get("note"), f"{where}.note", 400):
        out["note"] = note


def _threshold(c: _Check, raw: Any, where: str, is_test: bool) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, dict) and set(raw) == {"op", "value"}:
        raw = raw["value"] if isinstance(raw["value"], bool) else f"{raw['op']} {raw['value']}"
    if is_test:
        if isinstance(raw, bool):
            return {"op": "=", "value": raw}
        c.no(where, "must be true or false, because this output is a yes/no test")
        return None
    m = _THRESHOLD_RE.fullmatch(raw) if isinstance(raw, str) else None
    if not m or not m[1]:
        c.no(where, 'must be a comparison like ">= 3", in the units the output is shown in')
        return None
    op = {"==": "=", "<>": "!=", "≥": ">=", "≤": "<="}.get(m[1], m[1])
    value = float(m[2])
    if not abs(value) < BIGGEST:
        c.no(where, "is too large")
        return None
    return {"op": op, "value": tidy(value)}


def _way(start: str, end: str, needs: dict[str, set[str]]) -> list[str]:
    """The shortest way from ``start`` to ``end`` along what each needs, both included. They may be the same name."""
    paths, seen = [[start]], set()
    while paths:
        path = paths.pop(0)
        for nxt in sorted(needs[path[-1]]):
            if nxt == end:
                return [*path, end]
            if nxt not in seen:
                seen.add(nxt)
                paths.append([*path, nxt])
    return []


def _groups(needs: dict[str, set[str]]) -> list[list[str]]:
    """Formulas that depend on each other, together, each group after everything it needs (Tarjan, without recursion)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    out: list[list[str]] = []
    for root, direct in needs.items():
        if root in index:
            continue
        work = [(root, iter(sorted(direct)))]
        index[root] = low[root] = len(index)
        stack.append(root)
        while work:
            node, rest = work[-1]
            nxt = next(rest, None)
            if nxt is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    group = []
                    while not group or group[-1] != node:
                        group.append(stack.pop())
                    out.append(group)
            elif nxt not in index:
                index[nxt] = low[nxt] = len(index)
                stack.append(nxt)
                work.append((nxt, iter(sorted(needs[nxt]))))
            elif nxt in stack:
                low[node] = min(low[node], index[nxt])
    return out
