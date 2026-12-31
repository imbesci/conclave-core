from __future__ import annotations

import difflib
from itertools import pairwise
from typing import Any

from session_svc.calculators.formula import checker, grammar, parser
from session_svc.calculators.formula.grammar import Failure
from session_svc.calculators.formula.parser import Name
from session_svc.calculators.formula.runtime import Run, Table
from session_svc.calculators.model.formats import (
    MAX_PROBLEMS,
    OPS,
    ScenarioProblems,
    format_input,
    format_value,
    to_inner,
    tone_of,
)
from session_svc.calculators.model.reading_inputs import _groups, _way
from session_svc.calculators.model.results import Result
from session_svc.calculators.model.values import read_value, suggested_ends


class Model:
    """A checked document, ready to run."""

    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        self.periods: int = (doc.get("periods") or {}).get("count", 0)
        self.inputs = {i["name"]: i for i in doc["inputs"]}
        self.formulas = {f["name"]: f for f in doc["formulas"]}
        self.tables = {t["name"]: t for t in doc.get("tables", [])}
        self.outputs = {o["name"]: o for o in doc["outputs"]}
        self.trees = {n: parser.parse(f["formula"]) for n, f in self.formulas.items()}
        self.per_period = self._which_vary()
        self.names = self._names()
        self.uses: dict[str, checker.Uses] = {}
        self.order: list[list[str]] = []

    def _which_vary(self) -> set[str]:
        vary = {n for n, i in self.inputs.items() if i.get("per_period")}
        grew = True
        while grew:
            more = {
                n
                for n, tree in self.trees.items()
                if n not in vary and checker.varies(tree, vary.__contains__)
            }
            vary |= more
            grew = bool(more)
        return vary

    def _kind(self, tree: grammar.Node, seen: frozenset[str] = frozenset()) -> str:
        if tree[0] == "bool" or (tree[0] == "op" and tree[1] in OPS):
            return "bool"
        if tree[0] == "call":
            return (
                "bool"
                if tree[1] in ("and", "or", "not")
                else self._kind(tree[2][1], seen)
                if tree[1] == "if"
                else "number"
            )
        if tree[0] == "name":
            n = tree[1]
            if n in self.inputs:
                return {"switch": "bool", "choice": "text"}.get(self.inputs[n]["type"], "number")
            if n in self.trees and n not in seen:
                return self._kind(self.trees[n], seen | {n})
        return "number"

    def _names(self) -> dict[str, Name]:
        out = {
            n: Name(self._kind(("name", n)), n in self.per_period, tuple(i.get("options", ())))
            for n, i in self.inputs.items()
        }
        out |= {
            n: Name("bool" if self._kind(t) == "bool" else "number", n in self.per_period)
            for n, t in self.trees.items()
        }
        for n, t in self.tables.items():
            out[n] = Name(
                "table", False, tuple(t["keys"]), "text" if isinstance(t["keys"][0], str) else "number"
            )
        return out

    def check(self) -> list[str]:
        """Problems with the formulas themselves. Also works out the order to run them in."""
        problems = []
        for n, tree in self.trees.items():
            try:
                _, self.uses[n] = checker.check(
                    tree, self.names, per_period=n in self.per_period, has_periods=self.periods > 0
                )
            except grammar.FormulaError as e:
                problems.append(f"formulas.{n}: {e}")
        if problems:
            return problems
        mine = self.trees.keys()
        needs = {n: u.all & mine for n, u in self.uses.items()}
        now = {n: (u.same | u.whole) & mine for n, u in self.uses.items()}
        for group in _groups(needs):
            if len(group) == 1 and group[0] not in needs[group[0]]:
                self.order.append(group)
                continue
            inside = set(group)
            stuck = next(((n, w) for n in sorted(inside) for w in sorted(self.uses[n].whole & inside)), None)
            loop: list[str] = []
            if stuck:
                within = {n: needs[n] & inside for n in inside}
                loop = [stuck[0], *([stuck[1]] if stuck[1] == stuck[0] else _way(stuck[1], stuck[0], within))]
            else:
                todo = {n: now[n] & inside for n in inside}
                ordered: list[str] = []
                while todo:
                    ready = sorted(n for n, w in todo.items() if not w - set(ordered))
                    if not ready:
                        left = {n: w & todo.keys() for n, w in todo.items()}
                        loop = min((w for n in sorted(left) if (w := _way(n, n, left))), key=len)
                        break
                    ordered += ready
                    for n in ready:
                        del todo[n]
                if not loop:
                    self.order.append(ordered)
            if loop:
                steps = ", ".join(f"`{a}` needs `{b}`" for a, b in pairwise(loop))
                fix = (
                    f"read the period before with prev({loop[-1]}, start)"
                    if set(loop) <= self.per_period
                    else "remove one of these links"
                )
                problems.append(f"formulas.{loop[0]}: goes round in a circle ({steps}); {fix}")
        return problems

    def needed_for(self, names: set[str]) -> set[str]:
        out, todo = set(), list(names)
        while todo:
            n = todo.pop()
            if n not in out:
                out.add(n)
                todo += self.uses[n].all if n in self.uses else ()
        return out

    def moved_by(self, names: set[str]) -> set[str]:
        out = set(names)
        for group in self.order:
            if any(self.uses[n].all & out for n in group):
                out |= set(group)
        return out

    def starting(self) -> dict[str, Any]:
        return {n: i["default"] for n, i in self.inputs.items()}

    def read_values(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Values someone gave for some inputs, checked. Raises ``ScenarioProblems``."""
        problems, out = [], {}
        for n, v in raw.items():
            if n not in self.inputs:
                close = difflib.get_close_matches(str(n), self.inputs, n=1, cutoff=0.6)
                problems.append(
                    f"there is no input `{str(n)[:40]}`" + (f"; did you mean `{close[0]}`?" if close else "")
                )
                continue
            try:
                out[n] = read_value(self.inputs[n], v, self.periods)
            except ValueError as e:
                problems.append(f"{self.inputs[n]['label']}: {e}")
        if problems:
            raise ScenarioProblems(problems[:MAX_PROBLEMS])
        return out

    def read_values_freely(self, raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """`read_values` for somebody who has the real figure: only a limit the author set stops it.

        Also returns what lies outside a slider's suggested range, because that can still be a slip.
        """
        strict, warnings = self.inputs, []
        ends = {n: suggested_ends(strict[n]) for n in raw if n in strict}
        self.inputs = {n: {k: v for k, v in i.items() if k not in ends.get(n, ())} for n, i in strict.items()}
        try:
            out = self.read_values(raw)
        finally:
            self.inputs = strict
        for n, value in out.items():
            inp = strict[n]
            for v in value if isinstance(value, list) else [value]:
                if ("min" in ends[n] and v < inp["min"]) or ("max" in ends[n] and v > inp["max"]):
                    warnings.append(
                        f"{inp['label']}: {format_input({**inp, 'per_period': False}, v)} is outside the usual range of this calculator, "
                        f"{format_input(inp, inp['min'])} to {format_input(inp, inp['max'])}. Check the figure and its unit."
                    )
                    break
        return out, warnings

    def run(
        self, values: dict[str, Any] | None = None, *, base: Run | None = None, only: set[str] | None = None
    ) -> Run:
        """Work everything out for the starting values changed by ``values``. With ``base`` and ``only``, redo just those."""
        tables = {
            n: Table(tuple(t["keys"]), tuple(to_inner(t["type"], v) for v in t["values"]))
            for n, t in self.tables.items()
        }
        run = Run(self.periods, tables)
        if base:
            run.values = dict(base.values)
        for n, v in ((values or {}) if base else {**self.starting(), **(values or {})}).items():
            kind = self.inputs[n]["type"]
            run.values[n] = [to_inner(kind, x) for x in v] if isinstance(v, list) else to_inner(kind, v)
        for group in self.order:
            group = [n for n in group if only is None or n in only]
            series = [n for n in group if n in self.per_period]
            for n in group:
                run.values[n] = [] if n in self.per_period else run.work_out(self.trees[n], None, n)
            for t in range(1, self.periods + 1) if series else ():
                for n in series:
                    run.values[n].append(run.work_out(self.trees[n], t, n))
        return run

    def label(self, name: str) -> str:
        for of in (self.inputs, self.formulas, self.tables):
            if name in of:
                return of[name]["label"]
        return name

    def why(self, name: str, failure: Failure) -> str:
        return failure.reason if failure.at in ("", name) else f"{self.label(failure.at)}: {failure.reason}"

    def result(self, out: dict[str, Any], run: Run) -> Result:
        v = run.values[out["name"]]
        if isinstance(v, Failure):
            return Result(
                out["name"],
                out["label"],
                None,
                format_value(None, out["format"]),
                "",
                self.why(out["name"], v),
            )
        text = format_value(v, out["format"], out.get("unit", ""), out.get("decimals"))
        return Result(out["name"], out["label"], v, text, tone_of(out, v))

    def results(self, run: Run) -> list[Result]:
        return [self.result(o, run) for o in self.doc["outputs"]]

    def grid(self, values: dict[str, Any] | None = None, base: Run | None = None) -> list[list[Any]]:
        """The sensitivity table: the output for each pair of row and column values. A failure stays a ``Failure``."""
        s = self.doc["sensitivity"]
        rows, columns, out = s["rows"], s["columns"], s["output"]
        base = base or self.run(values)
        only = (
            self.needed_for({out}) & self.moved_by({rows["input"], columns["input"]}) & self.formulas.keys()
        )
        return [
            [
                self.run({rows["input"]: r, columns["input"]: k}, base=base, only=only).values[out]
                for k in columns["values"]
            ]
            for r in rows["values"]
        ]


_TOP = (
    "format",
    "title",
    "description",
    "periods",
    "inputs",
    "tables",
    "formulas",
    "outputs",
    "sensitivity",
    "charts",
    "cases",
)
