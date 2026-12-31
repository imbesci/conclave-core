from __future__ import annotations

import difflib
from collections.abc import Callable
from dataclasses import dataclass, field

from session_svc.calculators.formula.grammar import _COMPARE, FLEXIBLE, WHOLE, FormulaError, Node
from session_svc.calculators.formula.parser import Name
from session_svc.calculators.formula.tokens import _suggest


@dataclass
class Uses:
    """Which names a formula reads, and how: this period, the period before, or every period."""

    same: set[str] = field(default_factory=set)
    before: set[str] = field(default_factory=set)
    whole: set[str] = field(default_factory=set)
    tables: set[str] = field(default_factory=set)

    @property
    def all(self) -> set[str]:
        return self.same | self.before | self.whole


def varies(node: Node, names: Callable[[str], bool]) -> bool:
    """Whether an argument has a value for each period. ``names`` says which names do."""
    kind = node[0]
    if kind == "period":
        return True
    if kind == "name":
        return names(node[1])
    if kind == "neg":
        return varies(node[1], names)
    if kind == "op":
        return varies(node[2], names) or varies(node[3], names)
    if kind == "call":
        fn, args = node[1], node[2]
        if fn == "prev":
            return True
        if fn in FLEXIBLE and len(args) == 1:
            return False
        if fn == "at":
            return varies(args[1], names)
        if fn == "npv":
            return varies(args[0], names)
        if fn in WHOLE:
            return False
        if fn == "lookup":
            return varies(args[1], names)
        return any(varies(a, names) for a in args)
    return False


def check(tree: Node, names: dict[str, Name], *, per_period: bool, has_periods: bool) -> tuple[str, Uses]:
    """Check names, kinds of value and per-period use. Returns the kind of the result and what it reads."""
    uses = Uses()

    def is_series(n: str) -> bool:
        return n in names and names[n].per_period

    def want(node: Node, kind: str, each: bool, what: str) -> None:
        got = walk(node, each)
        if got != kind:
            words = {"number": "a number", "bool": "a yes/no test", "text": "a choice"}
            extra = (
                "; use if(test, 1, 0) to turn a test into a number"
                if (kind, got) == ("number", "bool")
                else ""
            )
            extra = (
                "; compare it with something, e.g. `x > 0`" if (kind, got) == ("bool", "number") else extra
            )
            raise FormulaError(f"{what} must be {words[kind]}, not {words[got]}{extra}")

    def every(node: Node, what: str) -> None:
        """A list argument: one value, or one for each period."""
        if varies(node, is_series):
            reading.append(True)
            want(node, "number", True, what)
            reading.pop()
        else:
            want(node, "number", False, what)

    reading: list[bool] = []

    def note(n: str) -> None:
        if names[n].per_period and reading:
            uses.whole.add(n)
        else:
            uses.same.add(n)

    def walk(node: Node, each: bool) -> str:
        kind = node[0]
        if kind == "num":
            return "number"
        if kind == "bool":
            return "bool"
        if kind == "text":
            raise FormulaError(f'"{node[1][:40]}" can only be compared with a choice input')
        if kind == "period":
            if not each:
                raise FormulaError("`period` only means something in a per-period formula")
            return "number"
        if kind == "periods":
            if not has_periods:
                raise FormulaError("`periods` needs the calculator to have periods")
            return "number"
        if kind == "name":
            n = node[1]
            if n not in names:
                raise FormulaError(f"unknown name `{n}`{_suggest(n, names)}")
            info = names[n]
            if info.kind == "table":
                raise FormulaError(f"`{n}` is a table; read it with lookup({n}, key)")
            if info.per_period and not each:
                raise FormulaError(
                    f"`{n}` has a value for each period; use sum({n}), at({n}, 3), last({n}), or make this formula per-period"
                )
            note(n)
            return info.kind
        if kind == "neg":
            want(node[1], "number", each, "what follows `-`")
            return "number"
        if kind == "op":
            return operator(node, each)
        return call(node, each)

    def operator(node: Node, each: bool) -> str:
        _, op, a, b = node
        if op not in _COMPARE:
            want(a, "number", each, f"the left of `{op}`")
            want(b, "number", each, f"the right of `{op}`")
            return "number"
        sides = [a, b]
        words = [s for s in sides if s[0] == "text"]
        if words:
            other = a if b[0] == "text" else b
            if len(words) == 2 or other[0] != "name" or names.get(other[1], Name("")).kind != "text":
                raise FormulaError(f'"{words[0][1][:40]}" can only be compared with a choice input')
            if op not in ("=", "!="):
                raise FormulaError("choices can only be compared with = or !=")
            options = names[other[1]].options
            if words[0][1] not in options:
                close = difflib.get_close_matches(words[0][1], options, n=1, cutoff=0.4)
                raise FormulaError(
                    f'"{words[0][1][:40]}" is not one of the choices of `{other[1]}`'
                    + (f'; did you mean "{close[0]}"?' if close else f" ({', '.join(options[:8])})")
                )
            walk(other, each)
            return "bool"
        left, right = walk(a, each), walk(b, each)
        if left != right:
            raise FormulaError(f"`{op}` compares two different kinds of value")
        if left != "number" and op not in ("=", "!="):
            raise FormulaError(f"`{op}` needs numbers on both sides")
        return "bool"

    def call(node: Node, each: bool) -> str:
        _, fn, args = node
        if fn == "if":
            want(args[0], "bool", each, "the test in `if`")
            then, other = walk(args[1], each), walk(args[2], each)
            if then != other or then == "text":
                raise FormulaError("both results of `if` must be the same kind of value")
            return then
        if fn in ("and", "or", "not"):
            for a in args:
                want(a, "bool", each, f"each part of `{fn}`")
            return "bool"
        if fn == "prev":
            if args[0][0] != "name":
                raise FormulaError(
                    "`prev` takes a name; put the calculation in its own per-period formula first"
                )
            n = args[0][1]
            if n not in names:
                raise FormulaError(f"unknown name `{n}`{_suggest(n, names)}")
            if not each:
                raise FormulaError("`prev` only means something in a per-period formula")
            if not names[n].per_period or names[n].kind != "number":
                raise FormulaError(
                    f"`{n}` has one value, not one for each period, so it has no previous period"
                )
            (uses.whole if reading else uses.before).add(n)
            want(args[1], "number", each, "the starting value of `prev`")
            return "number"
        if fn == "lookup":
            t = args[0]
            if t[0] != "name" or t[1] not in names or names[t[1]].kind != "table":
                tables = [n for n, i in names.items() if i.kind == "table"]
                raise FormulaError(
                    "`lookup` needs one of the calculator's tables first"
                    + (f": {', '.join(tables)}" if tables else "")
                )
            uses.tables.add(t[1])
            got = walk(args[1], each)
            if got != names[t[1]].table_key:
                raise FormulaError(
                    f"the key for `{t[1]}` must be {'a choice' if names[t[1]].table_key == 'text' else 'a number'}"
                )
            if got == "text":
                missing = [o for o in names[args[1][1]].options if o not in names[t[1]].options]
                if missing:
                    raise FormulaError(f'table `{t[1]}` has no row for "{missing[0]}"')
            return "number"
        if fn in FLEXIBLE:
            if len(args) == 1:
                every(args[0], f"each value in `{fn}`")
            else:
                for a in args:
                    want(a, "number", each, f"each value in `{fn}`")
            return "number"
        if fn in WHOLE:
            if fn in ("at", "first", "last", "xirr"):
                lists = args[:1] if fn != "xirr" else args
                for a in lists:
                    every(a, f"the values in `{fn}`")
                    if not varies(a, is_series):
                        raise FormulaError(f"`{fn}` needs a name that has a value for each period")
                if fn == "at":
                    want(args[1], "number", each, "the period in `at`")
                return "number"
            flows = args
            if fn == "npv":
                want(args[0], "number", each, "the rate in `npv`")
                flows = args[1:]
            for a in flows:
                every(a, f"each cash flow in `{fn}`")
            return "number"
        if fn == "round" and len(args) == 2:
            digits = args[1][1] if args[1][0] == "neg" else args[1]
            if digits[0] != "num" or not digits[1].is_integer() or digits[1] > 12:
                raise FormulaError(
                    "the decimals in `round` must be a plain whole number up to 12, like round(x, 2)"
                )
        for a in args:
            want(a, "number", each, f"each value in `{fn}`")
        return "number"

    kind = walk(tree, per_period)
    if kind == "text":
        raise FormulaError("the result must be a number or a yes/no test")
    return kind, uses
