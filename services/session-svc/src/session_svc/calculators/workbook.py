"""A calculator as an Excel workbook with live formulas, laid out here as plain cells and written to a file by the edge.

Every formula of the calculator becomes an Excel formula, so changing a blue cell on the Inputs sheet recalculates the lot,
including the sensitivity table and the saved cases. Two sheets of workings at the end repeat the formulas those two need,
one row for each table cell or case. Money over time uses Excel's own NPV, IRR, XIRR, PMT, PV and FV, whose definitions and
signs the calculator shares: NPV discounts its first value by one period, and money paid out is negative.

One difference remains: when several rates fit the same cash flows the calculator refuses, and Excel shows one of them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from session_svc.calculators import formula_language as lang
from session_svc.calculators.formula_language import Failure, Node, Run
from session_svc.calculators.model import Model, _places, format_input, format_value, to_inner
from session_svc.calculators.plain_words import _basis, in_words, plain

MAX_COPY_CELLS = 20_000
MAX_COPY_COLUMNS = 400
MAX_FORMULA = 8000

_DIRECT = {
    "abs": "ABS",
    "sqrt": "SQRT",
    "exp": "EXP",
    "ln": "LN",
    "floor": "INT",
    "if": "IF",
    "and": "AND",
    "or": "OR",
    "not": "NOT",
}
_LISTS = {"sum": "SUM", "avg": "AVERAGE", "min": "MIN", "max": "MAX"}
_LEVEL = {"=": 1, "!=": 1, "<": 1, "<=": 1, ">": 1, ">=": 1, "+": 2, "-": 2, "*": 3, "/": 3, "^": 4}
_ATOM = 9
_MIN_DAY = lang.MIN_DAY
_MAX_DAY = lang.MAX_DAY
_MIN_DATE_MONTH = 1900 * 12 + 2


def _int_literal(node: Node) -> int | None:
    if node[0] == "num" and node[1].is_integer():
        return int(node[1])
    if node[0] == "neg" and node[1][0] == "num" and node[1][1].is_integer():
        return -int(node[1][1])
    return None


def _not_whole(node: Node, text: str) -> str | None:
    if _int_literal(node) is not None:
        return None
    return f"ABS(({text})-ROUND({text},0))>1E-12*MAX(1,ABS({text}))"


def _as_whole(node: Node, text: str) -> str:
    n = _int_literal(node)
    return str(n) if n is not None else f"ROUND({text},0)"


@dataclass
class Sheet:
    name: str
    widths: list[float]
    freeze: str = ""
    cells: list[list[Any]] = field(default_factory=list)
    lists: list[list[Any]] = field(default_factory=list)

    def put(self, row: int, col: int, content: Any, style: str = "", fmt: str = "") -> None:
        if content is None or content == "":
            return
        kind = "b" if isinstance(content, bool) else "n" if isinstance(content, (int, float)) else "s"
        self.cells.append([row, col, kind, content, None, style, fmt])

    def formula(self, row: int, col: int, text: str, value: Any, style: str = "", fmt: str = "") -> None:
        if len(text) > MAX_FORMULA:
            return self.put(
                row, col, format_value(None, "number") if isinstance(value, Failure) else value, style, fmt
            )
        self.cells.append([row, col, "f", text, None if isinstance(value, Failure) else value, style, fmt])


@dataclass(frozen=True)
class Spot:
    """Where a name's value is: one cell, or a row of ``length`` cells, one for each period."""

    sheet: str
    row: int
    col: int
    length: int = 0
    over: int = 1


def column(n: int) -> str:
    out = ""
    while n:
        n, rest = divmod(n - 1, 26)
        out = chr(65 + rest) + out
    return out


def _number(x: float) -> str:
    return repr(int(x)) if x.is_integer() and abs(x) < 1e15 else repr(x).upper()


class Writer:
    """Turns formulas into Excel's, given where each name lives. ``home`` is the sheet the formula is written on."""

    def __init__(self, model: Model, home: str, spots: dict[str, Spot], run: Run) -> None:
        self.model, self.home, self.spots, self.run = model, home, spots, run
        self.helpers: dict[Any, Spot] = {}

    def varies(self, node: Node) -> bool:
        return lang.varies(node, self.model.per_period.__contains__)

    def cell(self, spot: Spot, t: int = 1) -> str:
        sheet = (
            "" if spot.sheet == self.home else f"'{spot.sheet}'!" if " " in spot.sheet else f"{spot.sheet}!"
        )
        fixed = "" if spot.length else "$"
        return f"{sheet}{fixed}{column(spot.col + t - 1)}${spot.row}"

    def across(self, spot: Spot) -> str:
        first, last = (
            Spot(spot.sheet, spot.row, spot.col),
            Spot(self.home, spot.row, spot.col + spot.length - 1),
        )
        return f"{self.cell(first)}:{self.cell(last)}"

    def plain_row(self, node: Node) -> Spot | None:
        if node[0] == "name" and node[1] in self.model.per_period:
            spot = self.spots[node[1]]
            return spot if spot.over == 1 else None
        return None

    def wanted(self, node: Node) -> list[tuple[str, Any]]:
        """The extra rows a formula needs: ("each", node) for an expression over the periods, ("flows", nodes) for IRR."""
        out: list[tuple[str, Any]] = []

        def look(n: Node) -> None:
            if n[0] == "neg":
                look(n[1])
            elif n[0] == "op":
                look(n[2])
                look(n[3])
            elif n[0] == "call":
                fn, args = n[1], n[2]
                for a in args:
                    look(a)
                if fn == "irr" and (len(args) > 1 or self.plain_row(args[0]) is None):
                    out.append(("flows", args))
                    return
                lists = (
                    args
                    if fn == "xirr"
                    else args[1:]
                    if fn == "npv"
                    else args[:1]
                    if fn in ("at", "first", "last") or (fn in _LISTS and len(args) == 1)
                    else ()
                )
                out.extend(("each", a) for a in lists if self.varies(a) and self.plain_row(a) is None)

        look(node)
        return list(dict.fromkeys(out))

    def length(self, helper: tuple[str, Any]) -> int:
        n = self.model.periods
        return n if helper[0] == "each" else sum(n if self.varies(a) else 1 for a in helper[1])

    def fill(self, sheet: Sheet, helper: tuple[str, Any], spot: Spot, style: str = "") -> None:
        """Write the cells of an extra row."""
        self.helpers[helper] = spot
        parts = [helper[1]] if helper[0] == "each" else helper[1]
        col = spot.col
        for a in parts:
            for t in range(1, self.model.periods + 1) if self.varies(a) else (None,):
                sheet.formula(spot.row, col, self.write(a, t), self.run.work_out(a, t), style, "#,##0.00")
                col += 1

    def row_of(self, node: Node) -> Spot:
        return self.plain_row(node) or self.helpers[("each", node)]

    def write(self, node: Node, t: int | None, about: Any = None) -> str:
        """``about`` is the current value, the first guess for a rate that Excel searches for."""
        return self._write(node, t, about)[0]

    def _in(self, node: Node, t: int | None, level: int) -> str:
        text, own = self._write(node, t)
        return text if own >= level else f"({text})"

    def _write(self, node: Node, t: int | None, about: Any = None) -> tuple[str, int]:
        kind = node[0]
        if kind == "num":
            if node[2].endswith("%"):
                return node[2], _ATOM
            return _number(node[1]), _ATOM
        if kind == "bool":
            return ("TRUE" if node[1] else "FALSE"), _ATOM
        if kind == "text":
            return '"' + node[1].replace('"', '""') + '"', _ATOM
        if kind == "period":
            return self.cell(self.spots["period"], t or 1), _ATOM
        if kind == "periods":
            return str(self.model.periods), _ATOM
        if kind == "name":
            spot = self.spots[node[1]]
            text = self.cell(spot, (t or 1) if spot.length else 1)
            return (f"{text}/{spot.over}", 3) if spot.over != 1 else (text, _ATOM)
        if kind == "neg":
            return "-" + self._in(node[1], t, 5), 5
        if kind == "op":
            op, level = node[1], _LEVEL[node[1]]
            left, right = (_ATOM, _ATOM) if op == "^" else (level + (level == 1), level + 1)
            return (
                f"{self._in(node[2], t, left)}{'<>' if op == '!=' else op}{self._in(node[3], t, right)}",
                level,
            )
        return self._call(node[1], node[2], t, about)

    def _call(self, fn: str, args: tuple[Node, ...], t: int | None, about: Any) -> tuple[str, int]:
        w = (
            [self.write(a, t) for a in args]
            if fn not in ("prev", "lookup", "irr", "xirr", "npv", "at", "first", "last")
            else []
        )
        if fn == "prev":
            return self._write(args[1], t) if t == 1 else self._write(args[0], (t or 2) - 1)
        if fn in _LISTS:
            only = args[0] if len(args) == 1 and self.varies(args[0]) else None
            return f"{_LISTS[fn]}({self.across(self.row_of(only)) if only else ','.join(w)})", _ATOM
        if fn in _DIRECT:
            return f"{_DIRECT[fn]}({','.join(w)})", _ATOM
        if fn == "ceil":
            return f"-INT(-({w[0]}))", 5
        if fn == "pow":
            return f"{self._in(args[0], t, _ATOM)}^{self._in(args[1], t, _ATOM)}", 4
        if fn == "yearfrac":
            return f"({self._in(args[1], t, 2)}-{self._in(args[0], t, 3)})/365", 3
        if fn == "round":
            d = w[1] if len(args) == 2 else "0"
            n = _int_literal(args[1]) if len(args) == 2 else 0
            if n is not None and n > 0:
                return f"IF(ABS({w[0]})>=1E+15,{w[0]},ROUND({w[0]},{d}))", _ATOM
            return f"ROUND({w[0]},{d})", _ATOM
        if fn == "npv":
            rate = self.write(args[0], t)
            flows = [self.across(self.row_of(a)) if self.varies(a) else self.write(a, t) for a in args[1:]]
            return f"IF(({rate})<=-1,NA(),NPV({','.join([rate, *flows])}))", _ATOM
        if fn in ("pmt", "pv", "fv"):
            r, n, a3 = w[0], w[1], w[2]
            a4 = w[3] if len(w) == 4 else "0"
            bad = f"OR(({r})<=-1,({n})<=0)" if fn == "pmt" else f"({r})<=-1"
            tiny = f"AND(ABS({r})<1E-8,ABS(({r})*({n}))<1E-7)"
            if fn == "pmt":
                approx = f"-((({a3})+({a4}))+({a3})*({r})*({n}))/(({n})*(1+({r})*(({n})-1)/2))"
            elif fn == "pv":
                approx = f"-(({a3})*({n})*(1+({r})*(({n})-1)/2)+({a4}))/(1+({r})*({n}))"
            else:
                approx = f"-(({a4})*(1+({r})*({n}))+({a3})*({n})*(1+({r})*(({n})-1)/2))"
            return f"IF({bad},NA(),IF({tiny},{approx},{fn.upper()}({','.join(w)})))", _ATOM
        if fn in ("year", "month", "day"):
            d = w[0]
            return f"IF(OR(({d})<{_MIN_DAY},({d})>={_MAX_DAY + 1}),NA(),{fn.upper()}({d}))", _ATOM
        if fn == "date":
            ry, rm, rd = (_as_whole(a, txt) for a, txt in zip(args, w, strict=True))
            checks = [c for a, txt in zip(args, w, strict=True) if (c := _not_whole(a, txt))]
            core = f"DATE({ry},{rm},{rd})"
            checks.extend(
                [
                    f"{ry}<1900",
                    f"{ry}>2199",
                    f"{ry}*12+{rm}-1<{_MIN_DATE_MONTH}",
                    f"{core}<{_MIN_DAY}",
                    f"{core}>{_MAX_DAY}",
                ]
            )
            return f"IF(OR({','.join(checks)}),NA(),{core})", _ATOM
        if fn == "edate":
            d, m = w[0], w[1]
            rm = _as_whole(args[1], m)
            core = f"EDATE(INT({d}),{rm})"
            checks = [f"({d})<{_MIN_DAY}", f"({d})>={_MAX_DAY + 1}"]
            if c := _not_whole(args[1], m):
                checks.append(c)
            checks.extend([f"{core}<{_MIN_DAY}", f"{core}>{_MAX_DAY}"])
            return f"IF(OR({','.join(checks)}),NA(),{core})", _ATOM
        guess = f",{about:.6g}" if isinstance(about, float) and -0.999 < about < 1e6 else ""
        if fn == "irr":
            spot = self.plain_row(args[0]) if len(args) == 1 else None
            core = f"IRR({self.across(spot or self.helpers[('flows', args)])}{guess})"
            return f"IF(OR({core}<-0.99-1E-9,{core}>9999+1E-4),NA(),{core})", _ATOM
        if fn == "xirr":
            flows, days = self.row_of(args[0]), self.row_of(args[1])
            fr, dr = self.across(flows), self.across(days)
            f0 = self.cell(Spot(flows.sheet, flows.row, flows.col))
            d0 = self.cell(Spot(days.sheet, days.row, days.col))
            first_nz = f"MATCH(TRUE,INDEX({fr}<>0,0),0)"
            sf = f"OFFSET({f0},0,{first_nz}-1,1,{flows.length + 1}-{first_nz})"
            sd = f"OFFSET({d0},0,{first_nz}-1,1,{days.length + 1}-{first_nz})"
            core = f"XIRR({sf},{sd}{guess})"
            bad_days = f"OR(MIN({dr})<{_MIN_DAY},MAX({dr})>={_MAX_DAY + 1},INT(MIN({dr}))<INT({d0}))"
            return f"IF({bad_days},NA(),IF(OR({core}<-0.99-1E-9,{core}>9999+1E-4),NA(),{core}))", _ATOM
        if fn in ("first", "last"):
            return self.cell(self.row_of(args[0]), 1 if fn == "first" else self.model.periods), _ATOM
        if fn == "at":
            row, n = self.row_of(args[0]), args[1]
            if n[0] == "num" and n[1].is_integer() and 1 <= n[1] <= self.model.periods:
                return self.cell(row, int(n[1])), _ATOM
            idx = self.write(n, t)
            checked = (
                _as_whole(n, idx)
                if _int_literal(n) is not None
                else f"IF(ABS(({idx})-ROUND({idx},0))<=1E-12*MAX(1,ABS({idx})),ROUND({idx},0),NA())"
            )
            return f"INDEX({self.across(row)},MATCH({checked},{self.across(self.spots['period'])},0))", _ATOM
        table = self.model.tables[args[0][1]]
        spot = self.spots[table["name"]]
        size = len(table["keys"]) - 1
        ref = f"'{spot.sheet}'!" if " " in spot.sheet else f"{spot.sheet}!"
        keys, values = (
            f"{ref}${column(c)}${spot.row}:${column(c)}${spot.row + size}" for c in (spot.col, spot.col + 1)
        )
        key = self.write(args[1], t)
        text = isinstance(table["keys"][0], str)
        found = (
            f"INDEX({values},MATCH({key if text else f'({key})+1E-12*ABS({key})'},{keys},{0 if text else 1}))"
        )
        return (f"{found}/10000", 3) if table["type"] == "bps" else (found, _ATOM)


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


class Workbook:
    def __init__(self, model: Model, values: dict[str, Any]) -> None:
        self.model, self.values = model, {**model.starting(), **values}
        self.changed = {n for n, v in values.items() if v != model.inputs[n]["default"]}
        self.run = model.run(values)
        self.n = model.periods
        self.labels = (model.doc.get("periods") or {}).get("labels", [])
        self.spots: dict[str, Spot] = {}
        self.sheets: list[Sheet] = []

    def sheet(self, name: str, widths: list[float], title: str, note: str = "", freeze: str = "") -> Sheet:
        s = Sheet(name, widths, freeze)
        s.put(1, 1, title, "title")
        s.put(2, 1, note, "note")
        self.sheets.append(s)
        return s

    def build(self) -> dict[str, Any]:
        summary = self.sheet(
            "Summary", [38, 18, 14, 14, 60], self.model.doc["title"], self.model.doc.get("description", "")
        )
        self._inputs()
        self._tables()
        self._workings()
        self._summary(summary)
        extra: list[Sheet] = []
        if self.model.doc.get("sensitivity"):
            extra += self._sensitivity()
        if self.model.doc.get("cases") or self.changed:
            extra += self._cases()
        self._sources()
        order = ["Summary", "Inputs", "Workings", "Sensitivity", "Cases", "Tables", "Sources"]
        self.sheets = [
            s for s in sorted(self.sheets, key=lambda s: order.index(s.name)) if len(s.cells) > 2
        ] + extra
        return {
            "title": self.model.doc["title"],
            "sheets": [
                {"name": s.name, "widths": s.widths, "freeze": s.freeze, "cells": s.cells, "lists": s.lists}
                for s in self.sheets
            ],
        }

    def _inputs(self) -> None:
        s = self.sheet(
            "Inputs",
            [38, 18, 12, 14, 14, 58, 50],
            "Inputs",
            "Change the blue cells. Every other sheet recalculates.",
            "B5",
        )
        for c, head in enumerate(
            ("Input", "Value", "Unit", "Lowest", "Highest", "Where it comes from", "Note"), 1
        ):
            s.put(4, c, head, "head")
        row = 5
        group = None
        for i in (i for i in self.model.doc["inputs"] if not i.get("per_period")):
            if i.get("group") != group:
                group = i.get("group")
                if group:
                    s.put(row, 1, group, "group")
                    row += 1
            kind, value = i["type"], self.values[i["name"]]
            s.put(row, 1, i["label"], "label")
            s.put(row, 2, _raw(kind, value), "input", _input_format(i, value))
            s.put(row, 3, i.get("unit"), "note")
            if i.get("min") is not None and i.get("max") is not None:
                for c, key in ((4, "min"), (5, "max")):
                    s.put(row, c, _raw(kind, i[key]), "note", _input_format(i, i[key]))
            basis = _basis(i)
            if i["name"] in self.changed:
                basis = f"Changed for this file from {format_input(i, i['default'])}. {basis}"
            s.put(row, 6, basis, "text")
            s.put(row, 7, i.get("note"), "text")
            self.spots[i["name"]] = Spot("Inputs", row, 2, 0, 10_000 if kind == "bps" else 1)
            if kind == "choice":
                s.lists.append([row, 2, i["name"]])
            elif kind == "switch":
                s.lists.append([row, 2, "TRUE,FALSE"])
            row += 1
        by_period = [i for i in self.model.doc["inputs"] if i.get("per_period")]
        if not by_period:
            return
        row += 1
        s.put(row, 1, "Inputs for each period", "head")
        for k, label in enumerate(self.labels):
            s.put(row, 2 + k, label, "head")
        s.put(row, 2 + self.n, "Unit", "head")
        s.put(row, 3 + self.n, "Where it comes from", "head")
        for i in by_period:
            row += 1
            s.put(row, 1, i["label"], "label")
            for k, v in enumerate(self.values[i["name"]]):
                s.put(row, 2 + k, _raw(i["type"], v), "input", _input_format(i, v))
            s.put(row, 2 + self.n, i.get("unit"), "note")
            s.put(row, 3 + self.n, _basis(i), "note")
            self.spots[i["name"]] = Spot("Inputs", row, 2, self.n, 10_000 if i["type"] == "bps" else 1)

    def _tables(self) -> None:
        choices = [i for i in self.model.doc["inputs"] if i["type"] == "choice"]
        s = self.sheet(
            "Tables",
            [32, 18, 40],
            "Tables",
            "Rows the formulas look values up in, and the choices of the inputs.",
        )
        row = 4
        for t in self.model.doc.get("tables", []):
            s.put(row, 1, t.get("key_label") or t["label"], "head")
            s.put(row, 2, t["label"], "head")
            s.put(row, 3, _basis(t), "note")
            self.spots[t["name"]] = Spot("Tables", row + 1, 1)
            for key, value in zip(t["keys"], t["values"], strict=True):
                row += 1
                s.put(row, 1, key, "label", "@" if isinstance(key, str) else "")
                s.put(
                    row,
                    2,
                    _raw(t["type"], value),
                    "input",
                    number_format(t["type"], value, _places(float(value))),
                )
            row += 2
        ranges = {}
        for i in choices:
            s.put(row, 1, f"Choices for {i['label']}", "head")
            ranges[i["name"]] = f"Tables!$A${row + 1}:$A${row + len(i['options'])}"
            for option in i["options"]:
                row += 1
                s.put(row, 1, option, "label", "@")
            row += 2
        for item in self.sheets[1].lists:
            item[2] = ranges.get(item[2], item[2])

    def _workings(self) -> None:
        model = self.model
        s = self.sheet(
            "Workings",
            [38, 62, 10, 16, *[13] * max(self.n, 1)],
            "Workings",
            "Every step, in the calculator’s order.",
            "E5",
        )
        for c, head in enumerate(("Step", "How it is worked out", "Unit", "Value"), 1):
            s.put(4, c, head, "head")
        for k, label in enumerate(self.labels):
            s.put(3, 5 + k, k + 1, "note")
            s.put(4, 5 + k, label, "head")
        self.spots["period"] = Spot("Workings", 3, 5, self.n)
        write = Writer(model, "Workings", self.spots, self.run)
        row, places = 5, {}
        for f in model.doc["formulas"]:
            each = f["name"] in model.per_period
            self.spots[f["name"]] = Spot("Workings", row, 5 if each else 4, self.n if each else 0)
            wanted = [h for h in write.wanted(model.trees[f["name"]]) if h not in places]
            for k, h in enumerate(wanted, 1):
                places[h] = Spot("Workings", row + k, 5, write.length(h))
            row += 1 + len(wanted)
        write.helpers = dict(places)
        for f in model.doc["formulas"]:
            name, tree = f["name"], model.trees[f["name"]]
            spot, fmt = self.spots[name], "percent" if f["format"] == "bps" else f["format"]
            s.put(spot.row, 1, f["label"], "label")
            s.put(spot.row, 2, plain(in_words(tree), model), "note")
            s.put(spot.row, 3, f.get("unit"), "note")
            values = self.run.values[name] if spot.length else [self.run.values[name]]
            for k, v in enumerate(values):
                decimals = 2 if f["format"] == "bps" else f.get("decimals")
                text = write.write(tree, k + 1 if spot.length else None, v)
                s.formula(spot.row, spot.col + k, text, v, "value", number_format(fmt, v, decimals))
        for h, spot in places.items():
            nodes = [h[1]] if h[0] == "each" else h[1]
            what = (
                "Money in order, for the return above"
                if h[0] == "flows"
                else "Each period, for the step above"
            )
            s.put(spot.row, 1, what, "helper")
            s.put(spot.row, 2, ", then ".join(plain(in_words(a), model) for a in nodes), "note")
            write.fill(s, h, spot, "helper")

    def _out(self, write: Writer, out: dict[str, Any], value: Any) -> tuple[str, Any, str]:
        """An output's cell on a sheet people read: the workings cell, in the units it is shown in."""
        text = write.cell(write.spots[out["name"]])
        if out["format"] == "bps":
            text, value = f"{text}*10000", value * 10_000 if isinstance(value, float) else value
        return text, value, number_format(out["format"], value, out.get("decimals"))

    def _summary(self, s: Sheet) -> None:
        for c, head in enumerate(("Result", "Value", "Unit", "Reading", "What it means"), 1):
            s.put(4, c, head, "head")
        write = Writer(self.model, "Summary", self.spots, self.run)
        row = 5
        for o in self.model.doc["outputs"]:
            r = self.model.result(o, self.run)
            text, value, fmt = self._out(write, o, self.run.values[o["name"]])
            s.put(row, 1, o["label"], "label")
            s.formula(row, 2, text, value, "result", fmt)
            s.put(row, 3, o.get("unit"), "note")
            said, means = '""', [o["note"]] if o.get("note") else []
            for tone, word in (("good", "Good"), ("bad", "Poor")):
                if rule := o.get(tone):
                    want = rule["value"]
                    limit = (
                        ("TRUE" if want else "FALSE")
                        if isinstance(want, bool)
                        else _number(want / (100 if o["format"] == "percent" else 1))
                    )
                    said = f'IF($B{row}{"<>" if rule["op"] == "!=" else rule["op"]}{limit},"{word}",{said})'
                    shown = (
                        "Yes"
                        if want is True
                        else "No"
                        if want is False
                        else format_input({"type": o["format"], "unit": o.get("unit", "")}, want)
                    )
                    means.append(f"{word} when {_RULE[rule['op']]} {shown}.")
            if said != '""':
                s.formula(
                    row,
                    4,
                    said,
                    {"good": "Good", "bad": "Poor", "": ""}[r.tone] if r.value is not None else Failure(""),
                    "value",
                )
            s.put(row, 5, " ".join(means), "text")
            row += 1
        s.put(row + 1, 1, "Change the blue cells on the Inputs sheet and these results follow.", "note")

    def _copies(self, name: str, title: str, only: list[str], count: int) -> Sheet | None:
        """The sheet for repeated workings, or None when there would be too many of them."""
        probe = Writer(self.model, name, self.spots, self.run)
        columns = sum(max(1, self.n) if n in self.model.per_period else 1 for n in only)
        columns += sum(probe.length(h) for n in only for h in probe.wanted(self.model.trees[n]))
        if columns > MAX_COPY_COLUMNS or columns * count > MAX_COPY_CELLS:
            return None
        s = Sheet(name, [30, *[12] * (columns + 2)], "B4")
        s.put(1, 1, title, "title")
        return s

    def _copy(
        self, s: Sheet, row: int, first: int, only: list[str], spots: dict[str, Spot], run: Run
    ) -> dict[str, Spot]:
        """The formulas in ``only`` once more, on one row, for another set of inputs. Returns where everything now is."""
        spots = dict(spots)
        write = Writer(self.model, s.name, spots, run)
        col, places = first, {}
        for n in only:
            length = self.n if n in self.model.per_period else 0
            spots[n] = Spot(s.name, row, col, length)
            if row == 4:
                s.put(3, col, self.model.label(n), "head")
            col += max(1, length)
        for n in only:
            for h in write.wanted(self.model.trees[n]):
                if h not in places:
                    places[h] = Spot(s.name, row, col, write.length(h))
                    col += places[h].length
        write.helpers = dict(places)
        for n in only:
            tree, spot = self.model.trees[n], spots[n]
            for k, v in enumerate(run.values[n] if spot.length else [run.values[n]]):
                s.formula(
                    row,
                    spot.col + k,
                    write.write(tree, k + 1 if spot.length else None, v),
                    v,
                    "helper",
                    "#,##0.0000",
                )
        for h, spot in places.items():
            write.fill(s, h, spot, "helper")
        return spots

    def _sensitivity(self) -> list[Sheet]:
        model, d = self.model, self.model.doc["sensitivity"]
        rows, columns, out = d["rows"], d["columns"], model.outputs[d["output"]]
        side, top = model.inputs[rows["input"]], model.inputs[columns["input"]]
        s = self.sheet(
            "Sensitivity",
            [26, *[14] * len(columns["values"])],
            f"{out['label']} as two inputs change",
            "",
            "B6",
        )
        s.put(
            3,
            1,
            f"Down: {side['label']}. Across: {top['label']}. The other inputs are as on the Inputs sheet.",
            "note",
        )
        for c, v in enumerate(columns["values"], 2):
            s.put(5, c, _raw(top["type"], v), "input", _input_format(top, v))
        for r, v in enumerate(rows["values"], 6):
            s.put(r, 1, _raw(side["type"], v), "input", _input_format(side, v))
        moved = model.needed_for({out["name"]}) & model.moved_by({side["name"], top["name"]})
        only = [f["name"] for f in model.doc["formulas"] if f["name"] in moved]
        copies = self._copies(
            "Sensitivity workings",
            "One row for each cell of the sensitivity table",
            only,
            len(rows["values"]) * len(columns["values"]),
        )
        grid = None if copies else model.grid(base=self.run)
        if not copies:
            s.put(
                2, 1, "These results are fixed: this calculator is too long to repeat for every cell.", "note"
            )
        k = 4
        for r, rv in enumerate(rows["values"]):
            for c, cv in enumerate(columns["values"]):
                spots = {
                    **self.spots,
                    side["name"]: Spot("Sensitivity", 6 + r, 1, 0, self.spots[side["name"]].over),
                    top["name"]: Spot("Sensitivity", 5, 2 + c, 0, self.spots[top["name"]].over),
                }
                if copies:
                    run = model.run({side["name"]: rv, top["name"]: cv}, base=self.run, only=set(only))
                    copies.put(k, 1, f"{format_input(side, rv)}, {format_input(top, cv)}", "helper")
                    write = Writer(model, "Sensitivity", self._copy(copies, k, 2, only, spots, run), run)
                    text, value, fmt = self._out(write, out, run.values[out["name"]])
                    s.formula(6 + r, 2 + c, text, value, "value", fmt)
                elif grid and not isinstance(v := grid[r][c], Failure):
                    s.put(
                        6 + r,
                        2 + c,
                        v * 10_000 if out["format"] == "bps" else v,
                        "value",
                        number_format(out["format"], v, out.get("decimals")),
                    )
                elif grid:
                    s.put(6 + r, 2 + c, format_value(None, "number"), "note")
                k += 1
        return [copies] if copies else []

    def _cases(self) -> list[Sheet]:
        model = self.model
        cases = [{"name": "Starting values", "values": {}}] if self.changed else []
        cases += model.doc.get("cases", [])
        s = self.sheet("Cases", [38, *[18] * (len(cases) + 1)], "Saved cases, side by side", "", "B5")
        s.put(4, 1, "Inputs", "head")
        s.put(4, 2, "This file", "head")
        varied = {n for c in cases for n in c["values"]} | self.changed
        moved = model.needed_for(set(model.outputs)) & model.moved_by(varied)
        only = [f["name"] for f in model.doc["formulas"] if f["name"] in moved]
        series = [i["name"] for i in model.doc["inputs"] if i.get("per_period")]
        copies = self._copies("Case workings", "One row for each case", only, len(cases))
        if not copies:
            s.put(
                2,
                1,
                "The saved cases are fixed: this calculator is too long to repeat for each of them.",
                "note",
            )
        scalars = [i for i in model.doc["inputs"] if not i.get("per_period")]
        outputs_at = 5 + len(scalars) + len(series) + 1
        s.put(outputs_at, 1, "Results", "head")
        here = Writer(model, "Cases", self.spots, self.run)
        for r, i in enumerate([*scalars, *(model.inputs[n] for n in series)], 5):
            s.put(r, 1, i["label"], "label")
            v = self.values[i["name"]]
            if i.get("per_period"):
                s.put(r, 2, "By period", "note")
            else:
                s.formula(
                    r, 2, here.cell(self.spots[i["name"]]), _raw(i["type"], v), "value", _input_format(i, v)
                )
        for r, o in enumerate(model.doc["outputs"], outputs_at + 1):
            s.put(r, 1, o["label"], "label")
            text, value, fmt = self._out(here, o, self.run.values[o["name"]])
            s.formula(r, 2, text, value, "result", fmt)
        for c, case in enumerate(cases, 3):
            s.put(4, c, case["name"], "head")
            values = {**model.starting(), **case["values"]}
            run = model.run(values)
            spots = dict(self.spots)
            for r, i in enumerate(scalars, 5):
                v, spot = values[i["name"]], self.spots[i["name"]]
                if i["name"] in case["values"] or i["name"] in self.changed:
                    s.put(r, c, _raw(i["type"], v), "input", _input_format(i, v))
                else:
                    s.formula(r, c, here.cell(spot), _raw(i["type"], v), "value", _input_format(i, v))
                spots[i["name"]] = Spot("Cases", r, c, 0, spot.over)
            col = 2
            for r, n in enumerate(series, 5 + len(scalars)):
                own = n in case["values"] or n in self.changed
                s.put(r, c, "Its own, by period" if own else "By period", "note")
                if copies:
                    i, spot = model.inputs[n], self.spots[n]
                    for k, v in enumerate(values[n]):
                        if own:
                            copies.put(c + 1, col + k, _raw(i["type"], v), "input", _input_format(i, v))
                        else:
                            copies.formula(
                                c + 1,
                                col + k,
                                here.cell(spot, k + 1),
                                _raw(i["type"], v),
                                "helper",
                                _input_format(i, v),
                            )
                    if c == 3:
                        copies.put(3, col, i["label"], "head")
                    spots[n] = Spot(copies.name, c + 1, col, self.n, spot.over)
                    col += self.n
            if copies:
                copies.put(c + 1, 1, case["name"], "helper")
                write = Writer(model, "Cases", self._copy(copies, c + 1, col, only, spots, run), run)
            for r, o in enumerate(model.doc["outputs"], outputs_at + 1):
                if copies:
                    text, value, fmt = self._out(write, o, run.values[o["name"]])
                    s.formula(r, c, text, value, "result", fmt)
                else:
                    s.put(r, c, model.result(o, run).text, "result")
        return [copies] if copies else []

    def _sources(self) -> None:
        s = self.sheet(
            "Sources",
            [38, 24, 60, 24, 80],
            "Sources",
            "Where each starting value was found. The rest are assumptions.",
        )
        for c, head in enumerate(("Value", "Starting value", "Found in", "Place", "What it says there"), 1):
            s.put(4, c, head, "head")
        row = 5
        for i in [*self.model.doc["inputs"], *self.model.doc.get("tables", [])]:
            if ref := i.get("source"):
                place = ", ".join(
                    f"{w} {ref[k]}"
                    for k, w in (("page", "page"), ("sheet", "sheet"), ("cell", "cell"))
                    if ref.get(k)
                )
                value = format_input(i, i["default"]) if "default" in i else "Table"
                for c, text in enumerate(
                    (i["label"], value, ref["object_ref"], place, ref.get("quote", "")), 1
                ):
                    s.put(row, c, text, "label" if c == 1 else "text")
                row += 1
        if row == 5:
            self.sheets.remove(s)


_RULE = {
    "=": "it is",
    "!=": "it is not",
    "<": "below",
    "<=": "at or below",
    ">": "above",
    ">=": "at or above",
}


def workbook(model: Model, values: dict[str, Any] | None = None) -> dict[str, Any]:
    """The cells of the workbook for ``values`` (starting values where it says nothing)."""
    return Workbook(model, values or {}).build()
