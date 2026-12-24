"""The formula language of a calculator: read the text into a tree, check the tree, walk the tree.

A formula is data an agent wrote, so nothing here runs code: no ``eval``, no attribute access, no names from outside the
document. ``conclave-edge/web/src/lib/scenario-engine.ts`` is the same language for instant sliders, and
``tests/scenario_cases.json`` holds both to the same answers. Change one, change the other, add a case.

The language:

* Numbers (``1.5``, ``5%``, ``25bps``), ``true``/``false``, names from the document, ``+ - * / ^``, comparisons, ``and or not``.
* ``if(test, then, otherwise)`` only looks at the branch it takes. ``and``/``or`` look at everything, as Excel does.
* A per-period name means this period's value inside a per-period formula. ``prev(name, start)`` is the period before.
* ``sum avg min max`` of one per-period value run over all its periods: ``min(cover)``. Given several arguments they work
  on this period's values: ``max(cash, 0)``.
* ``npv irr xirr pmt pv fv`` have Excel's definitions, argument order and signs. ``npv`` discounts its first value by one
  period, and money paid out is negative.
* Anything that has no answer (division by zero, no rate that fits) is a ``Failure`` that travels to whatever uses it.
"""

from __future__ import annotations

import calendar
import datetime as dt
import difflib
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Context
from itertools import pairwise
from typing import Any

MAX_CHARS = 600
MAX_NODES = 240
MAX_DEPTH = 24
# Walking one node of one formula for one period is a step. A run that needs more than this is refused, not left to spin.
MAX_STEPS = 400_000

EPOCH = dt.date(1899, 12, 30)  # so that a date is the same number here and in Excel
MIN_DAY, MAX_DAY = 61, 109_574  # 1 March 1900 (Excel's calendar is wrong before it) to 31 December 2199

Node = tuple


class FormulaError(ValueError):
    """The formula can't be read, or doesn't make sense. The text is written for whoever wrote the formula."""


class TooLarge(RuntimeError):
    """The model needs more steps than we allow."""


@dataclass(frozen=True)
class Failure:
    """A value that can't be calculated, why, and the name it started at."""

    reason: str
    at: str = ""


# --------------------------------------------------------------------------------------------- reading

_TOKEN_RE = re.compile(
    r"""\s*(?:
      (?P<num>(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)(?P<unit>\s*%|\s?bps\b)?
    | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
    | "(?P<dq>[^"]*)" | '(?P<sq>[^']*)'
    | (?P<op>\*\*|==|!=|<>|<=|>=|[-+*/^(),=<>])
    )""",
    re.VERBOSE,
)
_TIDY = str.maketrans({"×": "*", "÷": "/", "−": "-", "–": "-", "≤": "\x01", "≥": "\x02", "≠": "\x03", "“": '"', "”": '"'})
_SAME_OP = {"**": "^", "==": "=", "<>": "!="}
_COMPARE = {"=", "!=", "<", "<=", ">", ">="}
KEYWORDS = {"and", "or", "not", "true", "false", "if", "prev", "period", "periods"}

# name -> (fewest, most) arguments
FUNCTIONS: dict[str, tuple[int, int]] = {
    "if": (3, 3), "and": (1, 20), "or": (1, 20), "not": (1, 1), "prev": (2, 2),
    "sum": (1, 20), "avg": (1, 20), "min": (1, 20), "max": (1, 20),
    "abs": (1, 1), "round": (1, 2), "floor": (1, 1), "ceil": (1, 1), "sqrt": (1, 1),
    "pow": (2, 2), "exp": (1, 1), "ln": (1, 1),
    "npv": (2, 20), "irr": (1, 20), "xirr": (2, 2), "pmt": (3, 4), "pv": (3, 4), "fv": (3, 4),
    "at": (2, 2), "first": (1, 1), "last": (1, 1), "lookup": (2, 2),
    "date": (3, 3), "year": (1, 1), "month": (1, 1), "day": (1, 1), "edate": (2, 2), "yearfrac": (2, 2),
}  # fmt: skip
FLEXIBLE = {"sum", "avg", "min", "max"}
WHOLE = {"npv", "irr", "xirr", "at", "first", "last"}  # these always read every period
_OTHER_NAMES = {
    "average": "avg", "mean": "avg", "log": "ln", "power": "pow", "iff": "if", "iferror": "if", "ifs": "if",
    "index": "at", "vlookup": "lookup", "xlookup": "lookup", "roundup": "ceil", "rounddown": "floor", "int": "floor",
    "ceiling": "ceil", "offset": "prev", "lag": "prev", "previous": "prev",
}  # fmt: skip


def _suggest(word: str, known: Iterable[str]) -> str:
    known = list(known)
    close = difflib.get_close_matches(word, known, n=1, cutoff=0.6)
    if not close:
        parts = set(word.split("_"))
        close = [k for k in known if len(parts & set(k.split("_"))) >= 2][:1]
    return f"; did you mean `{close[0]}`?" if close else ""


def _tokens(text: str) -> list[tuple[str, Any, str]]:
    src = text.translate(_TIDY).replace("\x01", "<=").replace("\x02", ">=").replace("\x03", "!=")
    out: list[tuple[str, Any, str]] = []
    pos, end = 0, len(src.rstrip())
    while pos < end:
        m = _TOKEN_RE.match(src, pos)
        if not m or m.end() == pos:
            bad = src[pos:].strip()[:1]
            hint = {"&": "; write `and`", "|": "; write `or`", "$": "; leave out currency signs", "[": "; use at(name, 3) for one period",
                    ".": "; names have no dots", "%": "; a percent sign goes straight after a number", "?": "; write if(test, then, otherwise)", ";": "; separate arguments with commas"}.get(bad, "")  # fmt: skip
            raise FormulaError(f"can't read `{bad}`{hint}")
        raw = m[0].strip()
        if m["num"] is not None:
            digits = m["num"]
            if len(digits) > 1 and digits[0] == "0" and digits[1].isdigit():
                raise FormulaError(f"can't read `{digits}`; write large numbers without commas, like 1000000")
            if m.end() < len(src) and (src[m.end()].isalpha() or src[m.end()] == "_"):
                raise FormulaError(f"can't read `{raw}{src[m.end()]}…`; names can't start with a digit, and units belong on the input")
            unit = (m["unit"] or "").strip()
            value = float(digits)
            if not math.isfinite(value):
                raise FormulaError(f"`{digits}` is too large")
            out.append(("num", value / 100 if unit == "%" else value / 10_000 if unit == "bps" else value, digits + unit))
        elif m["name"] is not None:
            out.append(("name", m["name"].lower(), raw))
        elif m["op"]:
            op = _SAME_OP.get(m["op"], m["op"])
            out.append(("op", op, op))
        else:
            word = m["dq"] if m["dq"] is not None else m["sq"]
            out.append(("text", word, raw))
        pos = m.end()
    return out


class _Reader:
    def __init__(self, text: str) -> None:
        self.toks = _tokens(text)
        self.i = 0
        self.nodes = 0
        self.depth = 0

    def peek(self, ahead: int = 0) -> tuple[str, Any, str] | None:
        return self.toks[self.i + ahead] if self.i + ahead < len(self.toks) else None

    def is_op(self, *ops: str) -> bool:
        t = self.peek()
        return bool(t and t[0] == "op" and t[1] in ops)

    def is_word(self, word: str) -> bool:
        t = self.peek()
        return bool(t and t[0] == "name" and t[1] == word)

    def node(self, *parts: Any) -> Node:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise FormulaError("is too long; split it into smaller formulas")
        return parts

    def expect(self, op: str, where: str) -> None:
        if not self.is_op(op):
            t = self.peek()
            raise FormulaError(f"expected `{op}` {where}" + (f", found `{t[2]}`" if t else ", but the formula ends there"))
        self.i += 1

    def expression(self) -> Node:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise FormulaError("is nested too deeply; split it into smaller formulas")
        left = self.conjunction()
        while self.is_word("or"):
            self.i += 1
            left = self.node("call", "or", (left, self.conjunction()))
        self.depth -= 1
        return left

    def conjunction(self) -> Node:
        left = self.negation()
        while self.is_word("and"):
            self.i += 1
            left = self.node("call", "and", (left, self.negation()))
        return left

    def negation(self) -> Node:
        if self.is_word("not"):
            self.i += 1
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise FormulaError("is nested too deeply; split it into smaller formulas")
            inner = self.negation()
            self.depth -= 1
            return self.node("call", "not", (inner,))
        return self.comparison()

    def comparison(self) -> Node:
        left = self.addition()
        if self.is_op(*_COMPARE):
            op = self.toks[self.i][1]
            self.i += 1
            left = self.node("op", op, left, self.addition())
            if self.is_op(*_COMPARE):
                raise FormulaError("compares three things at once; write `a < b and b < c`")
        return left

    def addition(self) -> Node:
        left = self.product()
        while self.is_op("+", "-"):
            op = self.toks[self.i][1]
            self.i += 1
            left = self.node("op", op, left, self.product())
        return left

    def product(self) -> Node:
        left = self.signed()
        while self.is_op("*", "/"):
            op = self.toks[self.i][1]
            self.i += 1
            left = self.node("op", op, left, self.signed())
        return left

    def signed(self) -> Node:
        if self.is_op("-", "+"):
            minus = self.toks[self.i][1] == "-"
            self.i += 1
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise FormulaError("is nested too deeply; split it into smaller formulas")
            start = self.i
            inner = self.signed()
            self.depth -= 1
            if minus and inner[0] == "op" and inner[1] == "^" and not self._bracketed(start):
                raise FormulaError("`-a^b` is read differently in Excel; write `-(a^b)` or `(-a)^b`")
            return self.node("neg", inner) if minus else inner
        return self.power()

    def _bracketed(self, start: int) -> bool:
        """The operand that starts at ``start`` is one bracketed expression."""
        if self.toks[start][1] != "(" or self.toks[self.i - 1][1] != ")":
            return False
        level = 0
        for k in range(start, self.i):
            if self.toks[k][0] == "op":
                level += {"(": 1, ")": -1}.get(self.toks[k][1], 0)
            if level == 0:
                return k == self.i - 1
        return False

    def power(self) -> Node:
        base = self.atom()
        if self.is_op("^"):
            self.i += 1
            minus = self.is_op("-")
            if minus:
                self.i += 1
            exponent = self.atom()
            if minus:
                exponent = self.node("neg", exponent)
            base = self.node("op", "^", base, exponent)
            if self.is_op("^"):
                raise FormulaError("`a^b^c` is read differently in Excel; add brackets")
        return base

    def atom(self) -> Node:
        t = self.peek()
        if t is None:
            raise FormulaError("ends too early")
        self.i += 1
        kind, value, raw = t
        if kind == "num":
            return self.node("num", value, raw)
        if kind == "text":
            return self.node("text", value)
        if kind == "op":
            if value == "(":
                inner = self.expression()
                self.expect(")", "to close a bracket")
                return inner
            raise FormulaError(f"didn't expect `{raw}`")
        if self.is_op("("):
            return self.call(value)
        if value in ("true", "false"):
            return self.node("bool", value == "true")
        if value in ("period", "periods"):
            return self.node(value)
        if value in KEYWORDS:
            raise FormulaError(f"`{value}` needs brackets" if value in FUNCTIONS else f"didn't expect `{raw}`")
        return self.node("name", value)

    def call(self, name: str) -> Node:
        if name not in FUNCTIONS:
            other = _OTHER_NAMES.get(name)
            raise FormulaError(f"there is no function `{name}`" + (f"; use `{other}`" if other else _suggest(name, FUNCTIONS)))
        self.i += 1
        args: list[Node] = []
        if not self.is_op(")"):
            args.append(self.expression())
            while self.is_op(","):
                self.i += 1
                args.append(self.expression())
        self.expect(")", f"to end `{name}(`")
        low, high = FUNCTIONS[name]
        if not low <= len(args) <= high:
            wanted = str(low) if low == high else f"at least {low}" if high == 20 else f"{low} to {high}"
            extra = " (the second is its value before the first period)" if name == "prev" else ""
            raise FormulaError(f"`{name}` takes {wanted} argument{'' if wanted == '1' else 's'}{extra}, not {len(args)}")
        return self.node("call", name, tuple(args))


def parse(text: str) -> Node:
    """Read a formula. Raises ``FormulaError`` with a sentence saying what to change."""
    text = str(text or "").strip()
    if text.startswith("="):
        text = text[1:].strip()
    if not text:
        raise FormulaError("is empty")
    if len(text) > MAX_CHARS:
        raise FormulaError(f"is longer than {MAX_CHARS} characters; split it into smaller formulas")
    reader = _Reader(text)
    tree = reader.expression()
    left = reader.peek()
    if left:
        hint = "; write if(test, then, otherwise)" if left[1] in ("if", "else", "then") else ""
        hint = "; write large numbers without commas, like 1000000" if left[1] == "," else hint
        raise FormulaError(f"didn't expect `{left[2]}` after a complete formula{hint}")
    return tree


# --------------------------------------------------------------------------------------------- checking


@dataclass(frozen=True)
class Name:
    """What the checker knows about a name: its kind of value, and whether it has one value per period."""

    kind: str  # number | bool | text | table
    per_period: bool = False
    options: tuple[str, ...] = ()  # the choices of a text input, or a table's keys
    table_key: str = ""  # number | text, for tables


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
            extra = "; use if(test, 1, 0) to turn a test into a number" if (kind, got) == ("number", "bool") else ""
            extra = "; compare it with something, e.g. `x > 0`" if (kind, got) == ("bool", "number") else extra
            raise FormulaError(f"{what} must be {words[kind]}, not {words[got]}{extra}")

    def every(node: Node, what: str) -> None:
        """A list argument: one value, or one for each period."""
        if varies(node, is_series):
            reading.append(True)
            want(node, "number", True, what)
            reading.pop()
        else:
            want(node, "number", False, what)

    reading: list[bool] = []  # non-empty while inside an argument that is read for every period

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
                raise FormulaError("`prev` takes a name; put the calculation in its own per-period formula first")
            n = args[0][1]
            if n not in names:
                raise FormulaError(f"unknown name `{n}`{_suggest(n, names)}")
            if not each:
                raise FormulaError("`prev` only means something in a per-period formula")
            if not names[n].per_period or names[n].kind != "number":
                raise FormulaError(f"`{n}` has one value, not one for each period, so it has no previous period")
            (uses.whole if reading else uses.before).add(n)
            want(args[1], "number", each, "the starting value of `prev`")
            return "number"
        if fn == "lookup":
            t = args[0]
            if t[0] != "name" or t[1] not in names or names[t[1]].kind != "table":
                tables = [n for n, i in names.items() if i.kind == "table"]
                raise FormulaError("`lookup` needs one of the calculator's tables first" + (f": {', '.join(tables)}" if tables else ""))
            uses.tables.add(t[1])
            got = walk(args[1], each)
            if got != names[t[1]].table_key:
                raise FormulaError(f"the key for `{t[1]}` must be {'a choice' if names[t[1]].table_key == 'text' else 'a number'}")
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
                raise FormulaError("the decimals in `round` must be a plain whole number up to 12, like round(x, 2)")
        for a in args:
            want(a, "number", each, f"each value in `{fn}`")
        return "number"

    kind = walk(tree, per_period)
    if kind == "text":
        raise FormulaError("the result must be a number or a yes/no test")
    return kind, uses


# --------------------------------------------------------------------------------------------- arithmetic


def same_number(a: float, b: float) -> bool:
    """Equal apart from the last bits, so 0.1 + 0.2 is 0.3 and a covenant met exactly is met."""
    return a == b or abs(a - b) <= 1e-12 * max(abs(a), abs(b))


def round_half_away(x: float, digits: int = 0) -> float:
    """Excel's ROUND: halves away from zero, judged on 15 significant digits so 1.005 rounds to 1.01."""
    scale = 10.0 ** abs(digits)
    scaled = abs(x) * scale if digits >= 0 else abs(x) / scale
    if scaled >= 1e15:
        return x
    shown = Context(prec=15, rounding=ROUND_HALF_UP).create_decimal(scaled)  # formatting would round halves to even
    whole = math.floor(float(shown) + 0.5)
    out = whole / scale if digits >= 0 else whole * scale
    return -out if x < 0 else out


def to_day(value: dt.date) -> int:
    return (value - EPOCH).days


def from_day(day: float) -> dt.date:
    return EPOCH + dt.timedelta(days=math.floor(day))


class _Fail(Exception):
    def __init__(self, failure: Failure) -> None:
        self.failure = failure


def _fail(reason: str) -> _Fail:
    return _Fail(Failure(reason))


def _finite(x: float) -> float:
    if not math.isfinite(x):
        raise _fail("the result is too large")
    return x


def _divide(a: float, b: float) -> float:
    if b == 0:
        raise _fail("it divides by zero")
    return _finite(a / b)


def _power(a: float, b: float) -> float:
    if a == 0 and b <= 0:
        raise _fail("zero to the power of zero or less has no value")
    if a < 0 and b != math.floor(b):
        raise _fail("a negative number has no fractional power")
    try:
        return _finite(math.pow(a, b))
    except OverflowError:
        raise _fail("the result is too large") from None


def _date_value(day: float) -> dt.date:
    if not MIN_DAY <= day < MAX_DAY + 1:
        raise _fail("the date is outside 1900 to 2199")
    return from_day(day)


def _whole_number(x: float, what: str) -> int:
    n = math.floor(x + 0.5)
    if not same_number(x, float(n)):
        raise _fail(f"{what} must be a whole number")
    return n


def _signs(flows: list[float]) -> int:
    signs = [v > 0 for v in flows if v != 0]
    return sum(1 for a, b in pairwise(signs) if a != b)


_NO_RATE = "no rate makes these cash flows balance"
_MANY_RATES = "more than one rate makes these cash flows balance, so none of them is the return"


def _solve(f: Callable[[float], float], grid: list[float], unique: bool) -> float:
    """The one point on ``grid``'s range where ``f`` crosses zero. Refuses when there is none, or several."""
    points = [grid[0], grid[-1]] if unique else grid
    brackets: list[tuple[float, float, float]] = []
    last_x, last_y = points[0], f(points[0])
    if last_y == 0:
        brackets.append((last_x, last_x, 0.0))
    for x in points[1:]:
        y = f(x)
        if y == 0:
            brackets.append((x, x, 0.0))
        elif last_y != 0 and (last_y < 0) != (y < 0):
            brackets.append((last_x, x, last_y))
        last_x, last_y = x, y
    if not brackets:
        raise _fail(_NO_RATE)
    if len(brackets) > 1:
        raise _fail(_MANY_RATES)
    lo, hi, at_lo = brackets[0]
    if at_lo == 0:
        return lo
    for _ in range(200):
        mid = (lo + hi) / 2
        if mid <= lo or mid >= hi:
            break
        y = f(mid)
        if y == 0:
            return mid
        if (y < 0) == (at_lo < 0):
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


_MIN_LOG_RATE = -math.log(100.0)  # rate = -99%
_MAX_LOG_RATE = math.log(10_000.0)  # rate = +999,900%
_FACTORS = [10.0 ** (-4.0 + 6.0 * i / 400) for i in range(401)]  # 0.0001 to 100 (+999,900% to -99%)
_LOG_RATES = [_MIN_LOG_RATE + (_MAX_LOG_RATE - _MIN_LOG_RATE) * i / 400 for i in range(401)]


def _scale_flows(flows: list[float]) -> list[float]:
    peak = max(abs(v) for v in flows)
    scale = math.ldexp(1.0, math.frexp(peak)[1] - 1) if peak > 0 else 1.0
    return [v / scale for v in flows] if scale > 0 and math.isfinite(scale) else flows


def irr(flows: list[float]) -> float:
    """The rate at which ``flows``, one period apart starting now, are worth nothing. Excel's IRR, without a guess."""
    start = next((i for i, v in enumerate(flows) if v != 0), len(flows))
    end = len(flows)
    while end > start and flows[end - 1] == 0:
        end -= 1
    flows = flows[start:end]
    changes = _signs(flows)
    if not changes:
        raise _fail("a return needs money going out and money coming back")
    scaled = _scale_flows(flows)
    back = scaled[::-1]

    def worth(x: float) -> float:
        total = 0.0
        if x <= 1.0:
            for v in back:
                total = total * x + v
        else:
            inv = 1.0 / x
            for v in scaled:
                total = total * inv + v
        return total

    return 1 / _solve(worth, _FACTORS, changes == 1) - 1


def xirr(flows: list[float], days: list[float]) -> float:
    """Like ``irr`` with a date for each flow and a 365-day year. Excel's XIRR, without a guess."""
    for d in days:
        _date_value(d)
    whole = [math.floor(d) for d in days]
    if any(d < whole[0] for d in whole):
        raise _fail("the first date must be the earliest")
    net: dict[int, float] = {}
    mag: dict[int, float] = {}
    for d, v in zip(whole, flows, strict=True):
        net[d] = _finite(net.get(d, 0.0) + v)
        mag[d] = _finite(mag.get(d, 0.0) + abs(v))
    pairs = sorted((d, v) for d, v in net.items() if abs(v) > 1e-12 * mag[d])
    if len(pairs) < 2:
        raise _fail("a return needs cash flows on more than one date")
    ordered_flows = _scale_flows([v for _, v in pairs])
    changes = _signs(ordered_flows)
    if not changes:
        raise _fail("a return needs money going out and money coming back")
    first_day = pairs[0][0]
    years = [(d - first_day) / 365 for d, _ in pairs]
    longest = years[-1]

    def worth(u: float) -> float:
        # Only the sign matters. Measuring from the far end when the rate is negative keeps every power below 1.
        origin = longest if u < 0 else 0.0
        total = 0.0
        for v, y in zip(ordered_flows, years, strict=True):
            total += v * math.exp(-u * (y - origin))
        return total

    return math.exp(_solve(worth, _LOG_RATES, changes == 1)) - 1


def _growth(rate: float, n: float) -> float:
    """(1 + rate)^n - 1, accurate for tiny rates."""
    if rate <= -1:
        raise _fail("the rate must be above -100%")
    try:
        return _finite(math.expm1(n * math.log1p(rate)))
    except OverflowError:
        raise _fail("the result is too large") from None


def _pmt(rate: float, n: float, pv: float, fv: float) -> float:
    if n <= 0:
        raise _fail("the number of payments must be above zero")
    g = _growth(rate, n)
    return -(pv + fv) / n if g == 0 else -rate * (pv * (g + 1) + fv) / g


def _pv(rate: float, n: float, pmt: float, fv: float) -> float:
    g = _growth(rate, n)
    return -(fv + pmt * n) if g == 0 else _divide(-(pmt * g / rate + fv), g + 1)


def _fv(rate: float, n: float, pmt: float, pv: float) -> float:
    g = _growth(rate, n)
    return -(pv + pmt * n) if g == 0 else -(pv * (g + 1) + pmt * g / rate)


# --------------------------------------------------------------------------------------------- walking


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


def _month(n: int) -> tuple[int, int]:
    """Year and month of the ``n``-th month since year 0."""
    y, m = n // 12, n % 12 + 1
    if not 1900 <= y <= 2199:
        raise _fail("the date is outside 1900 to 2199")
    return y, m


def _in_calendar(day: int) -> float:
    if not MIN_DAY <= day <= MAX_DAY:
        raise _fail("the date is outside 1900 to 2199")
    return float(day)


def _date(y: float, m: float, d: float) -> float:
    """Excel's DATE: month 13 is next January, and day 0 is the last day of the month before."""
    year = _whole_number(y, "the year")
    if not 1900 <= year <= 2199:
        raise _fail("the date is outside 1900 to 2199")
    month_idx = year * 12 + _whole_number(m, "the month") - 1
    if month_idx < 1900 * 12 + 2:
        raise _fail("the date is outside 1900 to 2199")
    first = dt.date(*_month(month_idx), 1)
    return _in_calendar(to_day(first) + _whole_number(d, "the day") - 1)


def _edate(day: float, months: float) -> float:
    d = _date_value(day)
    y, m = _month(d.year * 12 + d.month - 1 + _whole_number(months, "the number of months"))
    return _in_calendar(to_day(dt.date(y, m, min(d.day, calendar.monthrange(y, m)[1]))))


def _exp(x: float) -> float:
    try:
        return _finite(math.exp(x))
    except OverflowError:
        raise _fail("the result is too large") from None


def _ln(x: float) -> float:
    if x <= 0:
        raise _fail("only a number above zero has a logarithm")
    return math.log(x)


def _sqrt(x: float) -> float:
    if x < 0:
        raise _fail("a negative number has no square root")
    return math.sqrt(x)


def _financial(fn: Callable[[float, float, float, float], float]) -> Callable[..., float]:
    return lambda a, b, c, d=0.0: _finite(fn(a, b, c, d))


_SIMPLE: dict[str, Callable[..., Any]] = {
    "and": lambda *v: all(v),
    "or": lambda *v: any(v),
    "not": lambda v: not v,
    "abs": abs,
    "round": lambda x, digits=0.0: round_half_away(x, int(digits)),
    "floor": lambda x: float(math.floor(x)),
    "ceil": lambda x: float(math.ceil(x)),
    "sqrt": _sqrt,
    "pow": _power,
    "exp": _exp,
    "ln": _ln,
    "pmt": _financial(_pmt),
    "pv": _financial(_pv),
    "fv": _financial(_fv),
    "date": _date,
    "year": lambda d: float(_date_value(d).year),
    "month": lambda d: float(_date_value(d).month),
    "day": lambda d: float(_date_value(d).day),
    "edate": _edate,
    "yearfrac": lambda a, b: (b - a) / 365,
}
