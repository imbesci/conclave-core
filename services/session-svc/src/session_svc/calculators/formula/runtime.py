from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from session_svc.calculators.formula.checker import varies
from session_svc.calculators.formula.finance import irr, xirr
from session_svc.calculators.formula.functions import _SIMPLE
from session_svc.calculators.formula.grammar import FLEXIBLE, MAX_STEPS, Failure, Node, TooLarge
from session_svc.calculators.formula.numbers import (
    _divide,
    _Fail,
    _fail,
    _finite,
    _power,
    _whole_number,
    same_number,
)


@dataclass(frozen=True)
class Table:
    keys: tuple[Any, ...]
    values: tuple[float, ...]


class Run:
    """The values of one run of a calculator, and the means to work out a formula from them.

    ``values[name]`` is one value, or a list with one value per period. A value that can't be calculated is a ``Failure``.
    """

    def __init__(self, periods: int, tables: dict[str, Table] | None = None) -> None:
        self.periods = periods
        self.tables = tables or {}
        self.values: dict[str, Any] = {}
        self.steps = 0

    def is_series(self, name: str) -> bool:
        return isinstance(self.values.get(name), list)

    def work_out(self, tree: Node, t: int | None, name: str = "") -> Any:
        """The value of ``tree`` in period ``t`` (counted from 1), or with ``t`` None for a formula without periods."""
        try:
            return self._walk(tree, t)
        except _Fail as stop:
            f = stop.failure
            return f if f.at else Failure(f.reason, name)

    def _name(self, name: str, t: int | None) -> Any:
        v = self.values[name]
        if isinstance(v, list):
            v = v[(t or 1) - 1]
        if isinstance(v, Failure):
            raise _Fail(v)
        return v

    def every(self, node: Node, t: int | None) -> list[Any]:
        """An argument that may have a value for each period, as a list."""
        if varies(node, self.is_series):
            return [self._walk(node, k) for k in range(1, self.periods + 1)]
        return [self._walk(node, t)]

    def _walk(self, node: Node, t: int | None) -> Any:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise TooLarge("this calculator needs too many steps; use fewer periods or formulas")
        kind = node[0]
        if kind == "num" or kind == "bool" or kind == "text":
            return node[1]
        if kind == "name":
            return self._name(node[1], t)
        if kind == "op":
            return self._operator(node, t)
        if kind == "neg":
            return -self._walk(node[1], t)
        if kind == "period":
            return float(t or 0)
        if kind == "periods":
            return float(self.periods)
        return self._call(node[1], node[2], t)

    def _operator(self, node: Node, t: int | None) -> Any:
        op = node[1]
        a, b = self._walk(node[2], t), self._walk(node[3], t)
        if op == "+":
            return _finite(a + b)
        if op == "-":
            return _finite(a - b)
        if op == "*":
            return _finite(a * b)
        if op == "/":
            return _divide(a, b)
        if op == "^":
            return _power(a, b)
        if isinstance(a, (str, bool)):
            return (a == b) is (op == "=")
        same = same_number(a, b)
        if op == "=":
            return same
        if op == "!=":
            return not same
        if op == "<":
            return a < b and not same
        if op == "<=":
            return a < b or same
        if op == ">":
            return a > b and not same
        return a > b or same

    def _call(self, fn: str, args: tuple[Node, ...], t: int | None) -> Any:
        if fn == "if":
            return self._walk(args[1] if self._walk(args[0], t) else args[2], t)
        if fn == "prev":
            return self._walk(args[1], t) if t == 1 else self._name(args[0][1], (t or 2) - 1)
        if fn in FLEXIBLE:
            got = self.every(args[0], t) if len(args) == 1 else [self._walk(a, t) for a in args]
            if fn == "min":
                return min(got)
            if fn == "max":
                return max(got)
            total = 0.0
            for v in got:
                total += v
            return _finite(total if fn == "sum" else total / len(got))
        if fn == "at":
            n = _whole_number(self._walk(args[1], t), "the period")
            if not 1 <= n <= self.periods:
                raise _fail(f"there is no period {n}")
            return self._walk(args[0], n)
        if fn in ("first", "last"):
            return self._walk(args[0], 1 if fn == "first" else self.periods)
        if fn == "irr":
            flows = [v for a in args for v in self.every(a, t)]
            self.steps += 100 * len(flows)
            return _finite(irr(flows))
        if fn == "xirr":
            flows, days = self.every(args[0], t), self.every(args[1], t)
            self.steps += 100 * len(flows)
            return _finite(xirr(flows, days))
        if fn == "npv":
            rate = self._walk(args[0], t)
            if rate <= -1:
                raise _fail("the rate must be above -100%")
            total, factor = 0.0, 1.0
            for a in args[1:]:
                for v in self.every(a, t):
                    factor *= 1 + rate
                    if factor == 0:
                        if v != 0:
                            raise _fail("the result is too large")
                        continue
                    if math.isinf(factor):
                        continue
                    total = _finite(total + v / factor)
            return _finite(total)
        if fn == "lookup":
            return self._lookup(self.tables[args[0][1]], self._walk(args[1], t))
        got = [self._walk(a, t) for a in args]
        return _SIMPLE[fn](*got)

    def _lookup(self, table: Table, key: Any) -> float:
        if isinstance(key, str):
            if key in table.keys:
                return table.values[table.keys.index(key)]
            raise _fail("the table has no row for this choice")
        found = None
        for k, v in zip(table.keys, table.values, strict=True):
            if k <= key or same_number(k, key):
                found = v
        if found is None:
            raise _fail("the value is below the first row of the table")
        return found
