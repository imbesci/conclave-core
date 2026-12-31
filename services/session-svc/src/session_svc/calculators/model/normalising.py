from __future__ import annotations

import difflib
import math
from typing import Any

from session_svc.calculators.formula import grammar, parser
from session_svc.calculators.formula.grammar import Failure
from session_svc.calculators.model.charts import _periods
from session_svc.calculators.model.document import _TOP, Model
from session_svc.calculators.model.formats import (
    MAX_CASES,
    MAX_CHARTS,
    MAX_FORMULAS,
    MAX_INPUTS,
    MAX_OUTPUTS,
    MAX_TABLES,
    MAX_TOTAL_STEPS,
    SCALE,
    SWEEP_POINTS,
    ScenarioProblems,
    shown_number,
    to_inner,
)
from session_svc.calculators.model.names import _from_name
from session_svc.calculators.model.outputs import _chart, _sensitivity
from session_svc.calculators.model.problems import _Check
from session_svc.calculators.model.reading_inputs import _input, _looks, _table, _threshold


def _shares(node: grammar.Node, model: Model) -> set[str]:
    """The percent and bps names whose value, a fraction, this part of a formula passes on: ``min(ltv, 1)`` but not ``ltv * 100``."""
    if node[0] == "name":
        of = model.inputs.get(node[1]) or model.formulas.get(node[1]) or {}
        return {node[1]} if of.get("type", of.get("format")) in SCALE else set()
    if node[0] == "neg":
        return _shares(node[1], model)
    if node[0] == "op" and node[1] in "+-":
        left, right = _shares(node[2], model), _shares(node[3], model)
        return left | right if left and right else set()
    if node[0] == "call" and node[1] in ("min", "max", "abs", "round", "prev", "at", "first", "last", "if"):
        args = node[2][1:] if node[1] == "if" else node[2] if node[1] in ("min", "max") else node[2][:1]
        return set().union(*(_shares(a, model) for a in args))
    return set()


def _lookups(node: Any) -> list[tuple[str, grammar.Node]]:
    """Every table a formula reads, with the key it is read by."""
    if not isinstance(node, tuple):
        return []
    own = [(node[2][0][1], node[2][1])] if node[:2] == ("call", "lookup") else []
    return own + [found for part in node for found in _lookups(part)]


def _table_keys(c: _Check, model: Model, saved: bool) -> None:
    """Point out number keys written like 50 for 50%. The key they are compared with is 0.5, so only the first row is ever used."""
    values = model.run().values
    told = set()
    for table, key in (found for tree in model.trees.values() for found in _lookups(tree)):
        keys = model.tables[table]["keys"]
        names = () if isinstance(keys[0], str) or table in told else sorted(_shares(key, model))
        if not names:
            continue
        reach = {}
        for n in names:
            if n in model.inputs:
                i = model.inputs[n]
                reach[n] = max(abs(to_inner(i["type"], i[end])) for end in ("min", "max")), i["type"]
            else:
                fmt, now = model.formulas[n]["format"], values[n]
                usual = 1.0 if fmt == "percent" else 0.1
                size = max(
                    (abs(v) for v in (now if isinstance(now, list) else [now]) if not isinstance(v, Failure)),
                    default=0.0,
                )
                reach[n] = math.inf if size >= usual * math.sqrt(SCALE[fmt]) else max(usual, size), fmt
        name = max(names, key=lambda n: reach[n][0])
        (top, kind), row = reach[name], max(keys, key=abs)
        if abs(row) <= top * (1 + 1e-9):
            continue
        told.add(table)
        meant = f"{_plain(row)}{'%' if kind == 'percent' else ' bps'}"
        why = (
            f"{_plain(row)} means {_plain(shown_number(row, kind))}{'%' if kind == 'percent' else ' bps'}, more than `{name}` "
            f"is expected to be, because keys are written as fractions; write {_plain(to_inner(kind, row))} for {meant}"
        )
        if abs(row) > 1 and abs(row) >= top * math.sqrt(SCALE[kind]) and not saved:
            c.no(f"tables.{table}.keys", why)
        else:
            c.warnings.append(f"tables.{table}.keys: {why}")


def _plain(x: float) -> str:
    return f"{x:.10f}".rstrip("0").rstrip(".")


def normalise(raw: Any, *, saved: bool = False) -> tuple[dict[str, Any], list[str]]:
    """Check a document and fill in what it leaves out. Returns it with warnings, or raises ``ScenarioProblems``.

    Normalising a normalised document changes nothing. ``saved`` is for a stored calculator whose tables and formulas are
    used again as they are: table keys that look wrong are then a warning, so that it can still be used.
    """
    c = _Check()
    f = c.fields(raw, "", _TOP)
    if f is None:
        raise ScenarioProblems(["the calculator must be an object with title, inputs, formulas and outputs"])
    doc: dict[str, Any] = {"format": 1, "title": c.text(f.get("title"), "title", 160, required=True)}
    if description := c.text(f.get("description"), "description", 1000, lines=True):
        doc["description"] = description
    if periods := _periods(c, f.get("periods")):
        doc["periods"] = periods
    count = periods["count"] if periods else 0
    taken: dict[str, str] = {}
    doc["inputs"] = [
        i
        for k, x in enumerate(c.items(f.get("inputs"), "inputs", MAX_INPUTS))
        if (i := _input(c, x, f"inputs[{k}]", taken, count))
    ]
    if tables := [
        t
        for k, x in enumerate(c.items(f.get("tables"), "tables", MAX_TABLES))
        if (t := _table(c, x, f"tables[{k}]", taken))
    ]:
        doc["tables"] = tables
    doc["formulas"] = []
    for k, x in enumerate(c.items(f.get("formulas"), "formulas", MAX_FORMULAS)):
        g = c.fields(
            x,
            f"formulas[{k}]",
            ("name", "label", "formula", "format", "unit", "decimals", "note", "per_period"),
        )
        name = (
            c.name(g.get("name"), f"formulas[{k}]", taken, "another input or formula")
            if g is not None
            else ""
        )
        if not name:
            continue
        where = f"formulas.{name}"
        out: dict[str, Any] = {
            "name": name,
            "label": c.text(g.get("label"), f"{where}.label", 80) or _from_name(name),
        }
        out["formula"] = c.text(g.get("formula"), f"{where}.formula", grammar.MAX_CHARS, required=True)
        if out["formula"]:
            try:
                parser.parse(out["formula"])
            except grammar.FormulaError as e:
                c.no(where, str(e))
        _looks(c, g, where, out)
        doc["formulas"].append(out)
    if not doc["inputs"] and not c.problems:
        c.no("inputs", "a calculator needs at least one input")
    if not doc["formulas"] and not c.problems:
        c.no("formulas", "a calculator needs at least one formula")
    c.stop_if_wrong()

    doc["outputs"] = []
    model = Model(doc)
    c.problems += model.check()
    c.stop_if_wrong()
    for g in doc["formulas"]:
        if g["name"] in model.per_period:
            g["per_period"] = True
        if model.names[g["name"]].kind == "bool":
            g["format"] = "yes_no"
        elif g["format"] == "yes_no":
            c.no(f"formulas.{g['name']}", "is a number, so its format can't be yes_no")
    _outputs(c, f.get("outputs"), doc, model)
    c.stop_if_wrong()

    model.outputs = {o["name"]: o for o in doc["outputs"]}
    if f.get("sensitivity") is not None and (s := _sensitivity(c, f["sensitivity"], model)):
        doc["sensitivity"] = s
    if charts := [
        g
        for k, x in enumerate(c.items(f.get("charts"), "charts", MAX_CHARTS))
        if (g := _chart(c, x, f"charts[{k}]", model))
    ]:
        doc["charts"] = charts
    if cases := _cases(c, f.get("cases"), model):
        doc["cases"] = cases
    c.stop_if_wrong()
    _check_size(c, model)
    c.stop_if_wrong()
    _table_keys(c, model, saved)
    c.stop_if_wrong()
    read = {n for u in model.uses.values() for n in u.all | u.tables}
    c.warnings += [f"inputs.{n}: no formula uses it" for n in model.inputs if n not in read]
    c.warnings += [f"tables.{n}: no formula uses it" for n in model.tables if n not in read]
    return doc, c.warnings


def _outputs(c: _Check, raw: Any, doc: dict[str, Any], model: Model) -> None:
    seen: set[str] = set()
    for k, x in enumerate(c.items(raw, "outputs", MAX_OUTPUTS)):
        g = c.fields(
            {"name": x} if isinstance(x, str) else x,
            f"outputs[{k}]",
            ("name", "label", "format", "unit", "decimals", "good", "bad", "headline", "note"),
        )
        if g is None:
            continue
        name = str(g.get("name"))[:40]
        where = f"outputs.{name}"
        if name not in model.formulas:
            close = difflib.get_close_matches(name, model.formulas, n=1, cutoff=0.6)
            c.no(
                f"outputs[{k}]",
                f"`{name}` is not one of the formulas" + (f"; did you mean `{close[0]}`?" if close else ""),
            )
            continue
        if name in seen:
            c.no(where, "is listed twice")
            continue
        seen.add(name)
        if name in model.per_period:
            c.no(
                where,
                f"has a value for each period; add a formula such as last({name}) or min({name}) and show that",
            )
            continue
        formula, is_test = model.formulas[name], model.names[name].kind == "bool"
        out: dict[str, Any] = {
            "name": name,
            "label": c.text(g.get("label"), f"{where}.label", 80) or formula["label"],
        }
        _looks(c, g, where, out, formula)
        if is_test:
            out["format"] = "yes_no"
        elif out["format"] == "yes_no":
            c.no(f"{where}.format", "is a number, so its format can't be yes_no")
        for tone in ("good", "bad"):
            if rule := _threshold(c, g.get(tone), f"{where}.{tone}", is_test):
                out[tone] = rule
        if g.get("headline"):
            out["headline"] = True
        doc["outputs"].append(out)
    if not doc["outputs"] and not c.problems:
        c.no("outputs", "a calculator needs at least one output: the name of a formula")


def _cases(c: _Check, raw: Any, model: Model) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for k, x in enumerate(c.items(raw, "cases", MAX_CASES)):
        g = c.fields(x, f"cases[{k}]", ("name", "values", "note", "by"))
        if g is None:
            continue
        name = c.text(g.get("name"), f"cases[{k}].name", 60, required=True)
        if not name:
            continue
        where = f"cases.{name}"
        if name.casefold() in {o["name"].casefold() for o in out} | {"base case"}:
            c.no(where, "this name is already used; the starting values are the base case")
        case: dict[str, Any] = {"name": name, "values": {}}
        if not isinstance(g.get("values", {}), dict):
            c.no(where, "`values` must be an object of input names and values")
        else:
            try:
                case["values"] = model.read_values(g.get("values", {}))
            except ScenarioProblems as e:
                for p in e.problems:
                    c.no(where, p)
        if note := c.text(g.get("note"), f"{where}.note", 400):
            case["note"] = note
        if isinstance(g.get("by"), dict):
            case["by"] = {k: str(v)[:120] for k, v in g["by"].items() if k in ("id", "name")}
        out.append(case)
    return out


def _check_size(c: _Check, model: Model) -> None:
    """Refuse a calculator that would make a page slow: count the steps of one run, times the runs a page needs."""
    try:
        steps = model.run().steps
    except grammar.TooLarge as e:
        c.no("", str(e))
        return
    runs = 1 + len(model.doc.get("cases", []))
    if s := model.doc.get("sensitivity"):
        runs += len(s["rows"]["values"]) * len(s["columns"]["values"])
    runs += SWEEP_POINTS * sum(1 for g in model.doc.get("charts", []) if g["over"] != "periods")
    if steps * runs > MAX_TOTAL_STEPS:
        c.no(
            "",
            "this calculator needs too many steps; use fewer periods, a smaller sensitivity table or fewer cases",
        )


def load(doc: dict[str, Any]) -> Model:
    """The model of a stored document."""
    model = Model(doc)
    if problems := model.check():
        raise ScenarioProblems(problems)
    return model
