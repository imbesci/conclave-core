"""Works out a small formula over named inputs, for checking a figure an answer says it calculated.

Not ``eval``: only the operations below exist, and only over inputs the caller has already found in a source. Bare
numbers may only change the unit (thousands, millions, percent, basis points), count periods (12 months, 4 quarters),
or be the ``1`` in a growth or compounding rate such as ``a / b - 1``. They can never be added as an amount or carry
the result, and every term of the result must depend materially on source inputs.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping
from decimal import Context, Decimal, DecimalException, localcontext
from typing import Literal

MAX_CHARS = 300
MAX_NODES = 60
MAX_TOTAL_CONSTANTS = 5
MAX_NON_ONE_CONSTANTS = 3

_PERIOD_COUNTS = frozenset(Decimal(n) for n in (1, 2, 3, 4, 12, 360, 365))
_RATE_SCALES = frozenset(Decimal(n) for n in (100, 10_000))
_UNIT_SCALES = frozenset(Decimal(n) for n in (100, 1_000, 10_000, 1_000_000, 1_000_000_000))
_CONSTANTS = _PERIOD_COUNTS | _UNIT_SCALES

_FUNCTIONS: dict[str, Callable[[list[Decimal]], Decimal]] = {
    "sum": lambda xs: sum(xs, Decimal(0)),
    "avg": lambda xs: sum(xs, Decimal(0)) / len(xs),
    "min": min,
    "max": max,
}

# Structural role of each evaluated AST node so bare constants can never sneak in as amounts or carry the result.
# - "one": literal constant 1
# - "const": other allowlisted constant
# - "period_ratio": pure ratio of two period counts (e.g. 1/3, 12/3, 365/360)
# - "expr": ordinary input-dependent expression
# - "ratio": input / input division (eligible for "- 1" / "1 -" growth/complement rates)
# - "compound": Pow of a ratio (e.g. (a / b) ** (1 / 3), eligible for "- 1" / "1 -")
# - "factor": 1 + r or 1 - r (only valid as base of Pow or multiplying/dividing an input expression)
# - "factor_pow": (1 + r) ** k (only valid inside "- 1" / "1 -" or multiplying/dividing an input expression)
# - "tiny_compound": Pow with |exp| < 1/12 (e.g. 1/365); only valid inside "- 1" / "1 -"
# - "rate": growth or complement rate (ratio - 1, 1 - ratio, (1 + r)**k - 1); may only scale by rate/period constants
_Kind = Literal["one", "const", "period_ratio", "expr", "ratio", "compound", "factor", "factor_pow", "tiny_compound", "rate"]
_UNCONSUMED_KINDS = frozenset({"one", "const", "period_ratio", "factor", "factor_pow", "tiny_compound"})
_RATE_ELIGIBLE = frozenset({"ratio", "compound", "factor_pow", "tiny_compound"})
_MIN_STANDALONE_EXP = Decimal(1) / Decimal(12)
_MIN_REL_SENSITIVITY = Decimal("1e-4")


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
    consts = [n for n in nodes if isinstance(n, ast.Constant)]
    if len(consts) > MAX_TOTAL_CONSTANTS:
        raise BadFormula("the formula has too many numbers of its own")
    non_ones = [n for n in consts if not (not isinstance(n.value, bool) and n.value == 1)]
    if len(non_ones) > MAX_NON_ONE_CONSTANTS:
        raise BadFormula("the formula has too many numbers of its own")
    used = sorted({n.id for n in nodes if isinstance(n, ast.Name) and n.id in inputs})
    if not used:
        raise BadFormula("the formula uses no input")
    has_extrema = any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("min", "max") for n in nodes
    )
    with localcontext(Context(prec=28)):
        try:
            value, uses_input, kind = _eval(tree, inputs)
        except (DecimalException, ZeroDivisionError, OverflowError) as exc:
            raise BadFormula("the formula can't be worked out") from exc
        if not uses_input or kind in _UNCONSUMED_KINDS:
            raise BadFormula("every term of the formula must depend on an input")
        if not value.is_finite():
            raise BadFormula("the formula can't be worked out")
        _check_sensitivity(tree, inputs, used, value, has_extrema=has_extrema)
    return value


def _check_sensitivity(
    tree: ast.AST,
    inputs: Mapping[str, Decimal],
    used: list[str],
    value: Decimal,
    *,
    has_extrema: bool,
) -> None:
    """Confirm the result moves materially with its inputs, closing algebraic cancellations and constant-dominated terms."""
    # 1. Overall relative sensitivity across same-direction and opposite-direction ~10% perturbations.
    patterns: list[dict[str, Decimal]] = []
    # Same-direction spread (catches sums, averages, products, unit scales)
    p_same = dict(inputs)
    for idx, name in enumerate(used):
        v = inputs[name]
        f = Decimal("1.10") + Decimal("0.03") * (idx % 5)
        p_same[name] = v * f if v != 0 else Decimal("0.10") + Decimal("0.03") * (idx % 5)
    patterns.append(p_same)
    # Opposite-direction perturbations (catches ratios, shares, growth rates where same-direction cancels)
    for flip in (False, True):
        p_opp = dict(inputs)
        for idx, name in enumerate(used):
            v = inputs[name]
            up = (idx % 2 == 0) ^ flip
            f = Decimal("1.10") if up else Decimal("0.90")
            p_opp[name] = v * f if v != 0 else (Decimal("0.10") if up else Decimal("-0.10"))
        patterns.append(p_opp)

    max_abs = Decimal(0)
    max_rel = Decimal(0)
    for perturbed in patterns:
        try:
            other, _, _ = _eval(tree, perturbed)
        except (BadFormula, DecimalException, ZeroDivisionError, OverflowError):
            continue
        if not other.is_finite():
            continue
        diff = abs(other - value)
        max_abs = max(max_abs, diff)
        if value != 0:
            rel = diff / abs(value)
            max_rel = max(max_rel, rel)

    if value != 0:
        if max_rel < _MIN_REL_SENSITIVITY:
            raise BadFormula("the result doesn't depend enough on the inputs")
    elif max_abs <= Decimal("1e-9"):
        raise BadFormula("the formula cancels out its own input")

    # 2. Per-variable dependence (outside min/max and zero-weighted inputs): no dead or cancelled variable terms.
    if not has_extrema and all(inputs[k] != 0 for k in used):
        for name in used:
            v = inputs[name]
            moved = False
            for factor in (Decimal("1.13"), Decimal("0.87")):
                single = dict(inputs)
                single[name] = v * factor
                try:
                    other, _, _ = _eval(tree, single)
                except (BadFormula, DecimalException, ZeroDivisionError, OverflowError):
                    continue
                if other.is_finite() and abs(other - value) > Decimal("1e-12"):
                    moved = True
                    break
            if not moved:
                raise BadFormula(f"the formula doesn't depend on {name}")
    elif has_extrema:
        # Even when a floor/cap branch of min/max is binding, every branch must individually depend on its own inputs
        # (closing cancelled branches like max((a * 100) / a, floor) while allowing max(sofr, floor) with binding floor).
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("min", "max"):
                for arg in node.args:
                    arg_used = sorted({n.id for n in ast.walk(arg) if isinstance(n, ast.Name) and n.id in inputs})
                    arg_val, _, _ = _eval(arg, inputs)
                    arg_extrema = any(
                        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("min", "max")
                        for n in ast.walk(arg)
                    )
                    _check_sensitivity(arg, inputs, arg_used, arg_val, has_extrema=arg_extrema)


def _eval(node: ast.AST, inputs: Mapping[str, Decimal]) -> tuple[Decimal, bool, _Kind]:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
            raise BadFormula("only numbers are allowed")
        number = Decimal(str(node.value))
        if number not in _CONSTANTS:
            raise BadFormula(f"{number} is not one of the inputs")
        return number, False, ("one" if number == 1 else "const")

    if isinstance(node, ast.Name):
        if node.id not in inputs:
            raise BadFormula(f"{node.id[:40]} is not one of the inputs")
        return inputs[node.id], True, "expr"

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        v, used, kind = _eval(node.operand, inputs)
        if kind in ("factor", "factor_pow", "tiny_compound"):
            raise BadFormula("that sign isn't allowed on a growth factor")
        out = -v if isinstance(node.op, ast.USub) else v
        if not used:
            return out, False, "const"
        return out, True, kind

    if isinstance(node, ast.BinOp):
        if isinstance(node.op, (ast.Sub, ast.Div)) and ast.dump(node.left) == ast.dump(node.right):
            raise BadFormula("the formula cancels out its own input")
        lv, lu, lk = _eval(node.left, inputs)
        rv, ru, rk = _eval(node.right, inputs)

        if isinstance(node.op, (ast.Add, ast.Sub)):
            if not lu and not ru:
                raise BadFormula("bare numbers can't be added or subtracted")
            if lu and ru:
                if lk in _UNCONSUMED_KINDS or rk in _UNCONSUMED_KINDS:
                    raise BadFormula("a growth factor can't be added directly to another term")
                return (lv + rv if isinstance(node.op, ast.Add) else lv - rv), True, "expr"
            # One side is a bare constant, the other uses an input: ONLY literal 1 in a growth/complement/compounding rate.
            if isinstance(node.op, ast.Sub):
                if not ru:
                    if rk != "one":
                        raise BadFormula("a bare number can't be subtracted from an input")
                    if lk not in _RATE_ELIGIBLE:
                        raise BadFormula("1 may only be subtracted from a ratio or compound rate")
                    return lv - rv, True, "rate"
                # 1 - expr
                if lk != "one":
                    raise BadFormula("a bare number can't be combined with an input like that")
                if rk in _RATE_ELIGIBLE:
                    return lv - rv, True, "rate"
                if rk in ("expr", "rate"):
                    return lv - rv, True, "factor"
                raise BadFormula("that subtraction isn't allowed")
            # Add with one bare constant: only 1 + r (or r + 1) as a compounding/growth factor.
            const_kind, other_kind = (rk, lk) if not ru else (lk, rk)
            if const_kind != "one" or other_kind in _UNCONSUMED_KINDS:
                raise BadFormula("a bare number can't be added as an amount")
            return lv + rv, True, "factor"

        if isinstance(node.op, (ast.Mult, ast.Div)):
            if not lu and not ru:
                # Only allow period/day-count ratios such as 1/3, 12/3, 365/360 — never 100 * 1_000_000.
                if isinstance(node.op, ast.Div) and lv in _PERIOD_COUNTS and rv in _PERIOD_COUNTS:
                    return lv / rv, False, "period_ratio"
                raise BadFormula("bare numbers can't be combined like that")
            if lu and ru:
                if lk == "tiny_compound" or rk == "tiny_compound":
                    raise BadFormula("that power must be part of a rate")
                if isinstance(node.op, ast.Mult):
                    return lv * rv, True, "expr"
                # Division of two input-dependent terms.
                out_kind: _Kind = "expr" if (lk in ("factor", "factor_pow") or rk in ("factor", "factor_pow")) else "ratio"
                return lv / rv, True, out_kind
            # One side uses an input, the other is a bare constant (unit conversion, period count, or averaging divisor).
            in_kind, c_val, c_kind = (lk, rv, rk) if lu else (rk, lv, lk)
            if in_kind in ("factor", "factor_pow", "tiny_compound"):
                raise BadFormula("a growth factor can't be scaled directly by a bare number")
            if in_kind == "rate":
                if c_kind != "period_ratio" and abs(c_val) not in (_RATE_SCALES | _PERIOD_COUNTS):
                    raise BadFormula("a rate can only be scaled by percent, basis points or period counts")
                val = lv * rv if isinstance(node.op, ast.Mult) else lv / rv
                return val, True, "rate"
            val = lv * rv if isinstance(node.op, ast.Mult) else lv / rv
            return val, True, "expr"

        if isinstance(node.op, ast.Pow):
            if not lu:
                raise BadFormula("only an input-based value can be raised to a power")
            if lk in ("compound", "factor_pow", "tiny_compound"):
                raise BadFormula("nested powers aren't allowed")
            if rk in ("factor", "factor_pow", "tiny_compound"):
                raise BadFormula("that exponent isn't allowed")
            if rv == 0 or rv == 1 or abs(rv) > 365 or lv < 0:
                raise BadFormula("that power isn't allowed")
            val = lv**rv
            if abs(rv) < _MIN_STANDALONE_EXP:
                if lk not in ("factor", "ratio"):
                    raise BadFormula("that power isn't allowed")
                return val, True, "tiny_compound"
            if lk == "factor":
                return val, True, "factor_pow"
            if lk == "ratio":
                return val, True, "compound"
            return val, True, "expr"

    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _FUNCTIONS
        and node.args
        and not node.keywords
    ):
        vals: list[Decimal] = []
        for arg in node.args:
            av, au, ak = _eval(arg, inputs)
            if not au or ak in _UNCONSUMED_KINDS:
                raise BadFormula("every argument must depend on an input")
            vals.append(av)
        return _FUNCTIONS[node.func.id](vals), True, "expr"

    raise BadFormula("only + - * / ** and sum, avg, min, max are allowed")
