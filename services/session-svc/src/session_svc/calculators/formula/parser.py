from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from session_svc.calculators.formula.grammar import (
    _COMPARE,
    _OTHER_NAMES,
    FUNCTIONS,
    KEYWORDS,
    MAX_CHARS,
    MAX_DEPTH,
    MAX_NODES,
    FormulaError,
    Node,
)
from session_svc.calculators.formula.tokens import _suggest, _tokens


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
            raise FormulaError(
                f"expected `{op}` {where}" + (f", found `{t[2]}`" if t else ", but the formula ends there")
            )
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
            raise FormulaError(
                f"`{value}` needs brackets" if value in FUNCTIONS else f"didn't expect `{raw}`"
            )
        return self.node("name", value)

    def call(self, name: str) -> Node:
        if name not in FUNCTIONS:
            other = _OTHER_NAMES.get(name)
            raise FormulaError(
                f"there is no function `{name}`"
                + (f"; use `{other}`" if other else _suggest(name, FUNCTIONS))
            )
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
            raise FormulaError(
                f"`{name}` takes {wanted} argument{'' if wanted == '1' else 's'}{extra}, not {len(args)}"
            )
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


@dataclass(frozen=True)
class Name:
    """What the checker knows about a name: its kind of value, and whether it has one value per period."""

    kind: str
    per_period: bool = False
    options: tuple[str, ...] = ()
    table_key: str = ""
