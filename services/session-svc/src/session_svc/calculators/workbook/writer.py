from __future__ import annotations

from typing import Any

from session_svc.calculators.formula import checker
from session_svc.calculators.formula.grammar import Node
from session_svc.calculators.formula.runtime import Run
from session_svc.calculators.model.document import Model
from session_svc.calculators.workbook.cells import (
    _ATOM,
    _DIRECT,
    _LEVEL,
    _LISTS,
    _MAX_DAY,
    _MIN_DATE_MONTH,
    _MIN_DAY,
    Sheet,
    Spot,
    _as_whole,
    _int_literal,
    _not_whole,
    _number,
    column,
)


class Writer:
    """Turns formulas into Excel's, given where each name lives. ``home`` is the sheet the formula is written on."""

    def __init__(self, model: Model, home: str, spots: dict[str, Spot], run: Run) -> None:
        self.model, self.home, self.spots, self.run = model, home, spots, run
        self.helpers: dict[Any, Spot] = {}

    def varies(self, node: Node) -> bool:
        return checker.varies(node, self.model.per_period.__contains__)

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

    def _write_special_call(
        self, fn: str, args: tuple[Node, ...], t: int | None, about: Any, w
    ) -> tuple[str, int]:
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
        return self._write_special_call(fn, args, t, about, w)
