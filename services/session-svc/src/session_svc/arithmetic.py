"""Works out a small formula over named inputs, for checking a figure an answer says it calculated.

Not ``eval``: only the operations below exist, and only over inputs the caller has already found in a source. Bare
numbers are limited to the few that arithmetic itself needs (100 for a percentage, 12 for months), so a formula can't
bring in the figure it is supposed to prove.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping
from decimal import Context, Decimal, DecimalException, localcontext

MAX_CHARS = 300
MAX_NODES = 60
MAX_CONSTANTS = 3
_CONSTANTS = {Decimal(n) for n in (1, 2, 3, 4, 12, 100, 360, 365, 1_000, 10_000, 1_000_000, 1_000_000_000)}
_FUNCTIONS: dict[str, Callable[[list[Decimal]], Decimal]] = {
    "sum": lambda xs: sum(xs, Decimal(0)),
    "avg": lambda xs: sum(xs, Decimal(0)) / len(xs),
    "min": min,
    "max": max,
}


class BadFormula(ValueError):
    """The formula uses something it may not, or can't be worked out."""


def evaluate(expression: str, inputs: Mapping[str, Decimal]) -> Decimal:
    """The value of ``expression``, where names refer to ``inputs``. Raises ``BadFormula`` for anything else."""
    if len(expression) > MAX_CHARS:
        raise BadFormula("the formula is too long")
    try:
        tree = ast.parse(expression.strip(), mode="eval").body
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
        raise BadFormula("the formula can't be read") from exc
    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_NODES:
        raise BadFormula("the formula is too long")
    if sum(isinstance(n, ast.Constant) for n in nodes) > MAX_CONSTANTS:
        raise BadFormula("the formula has too many numbers of its own")
    used = sorted({n.id for n in nodes if isinstance(n, ast.Name) and n.id in inputs})
    if not used:
        raise BadFormula("the formula uses no input")
    with localcontext(Context(prec=28)):
        try:
            value = _value(tree, inputs)
        except (DecimalException, ZeroDivisionError, OverflowError) as exc:
            raise BadFormula("the formula can't be worked out") from exc
        if not value.is_finite():
            raise BadFormula("the formula can't be worked out")
        # Verify the result actually depends on the inputs, defeating algebraic cancellations like (a * 100) / a,
        # a - (+a) + 100, or (a + 1) - a. Each variable gets a distinct multiplier and offset so even a - b with a == b shifts.
        changed = False
        for mult_base, add_base in (("1.0", "0.0"), ("0.9", "0.0")):
            perturbed = dict(inputs)
            for idx, name in enumerate(used):
                v = inputs[name]
                if mult_base == "1.0":
                    factor = Decimal(f"1.0{(idx % 7) + 1}3719")
                    offset = Decimal(f"0.0{(idx % 7) + 1}7311")
                else:
                    factor = Decimal(f"0.9{8 - (idx % 7)}137")
                    offset = Decimal(f"0.0{(idx % 7) + 1}2917")
                perturbed[name] = v * factor + offset
            try:
                other = _value(tree, perturbed)
            except (BadFormula, DecimalException, ZeroDivisionError, OverflowError):
                continue
            if other.is_finite() and abs(other - value) > Decimal("1e-18"):
                changed = True
                break
        if not changed:
            raise BadFormula("the formula cancels out its own input")
    return value


def _value(node: ast.AST, inputs: Mapping[str, Decimal]) -> Decimal:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
            raise BadFormula("only numbers are allowed")
        number = Decimal(str(node.value))
        if number not in _CONSTANTS:
            raise BadFormula(f"{number} is not one of the inputs")
        return number
    if isinstance(node, ast.Name):
        if node.id not in inputs:
            raise BadFormula(f"{node.id[:40]} is not one of the inputs")
        return inputs[node.id]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        v = _value(node.operand, inputs)
        return -v if isinstance(node.op, ast.USub) else v
    if isinstance(node, ast.BinOp):
        # x/x and x-x cancel the input out, which would leave a formula made only of its own numbers.
        if isinstance(node.op, (ast.Sub, ast.Div)) and ast.dump(node.left) == ast.dump(node.right):
            raise BadFormula("the formula cancels out its own input")
        a, b = _value(node.left, inputs), _value(node.right, inputs)
        if isinstance(node.op, ast.Add):
            return a + b
        if isinstance(node.op, ast.Sub):
            return a - b
        if isinstance(node.op, ast.Mult):
            return a * b
        if isinstance(node.op, ast.Div):
            return a / b
        if isinstance(node.op, ast.Pow):
            if abs(b) > 100 or a < 0:
                raise BadFormula("that power isn't allowed")
            return a**b
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _FUNCTIONS
        and node.args
        and not node.keywords
    ):
        return _FUNCTIONS[node.func.id]([_value(a, inputs) for a in node.args])
    raise BadFormula("only + - * / ** and sum, avg, min, max are allowed")
