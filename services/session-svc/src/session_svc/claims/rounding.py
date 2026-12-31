from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import replace
from decimal import Decimal

from session_svc.claims.code_check.syntax import _num_literal
from session_svc.claims.evidence.figures import Figure, figures_in
from session_svc.claims.evidence.headers import TableRowContext

_RATIO_DIVISORS = {"percent": Decimal(100), "bps": Decimal(10_000)}


def as_fraction(figure: Figure) -> Figure:
    """The figure itself, or for a percentage or basis points the plain fraction it stands for."""
    divisor = _RATIO_DIVISORS.get(figure.kind)
    if divisor is None:
        return figure
    return replace(
        figure, value=figure.value / divisor, kind="amount", has_unit=False, step=figure.step / divisor
    )


def _scale_const_exp(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and not isinstance(node.value, bool)
        and isinstance(node.value, (int, float))
    ):
        if node.value in (100, 100.0):
            return 2
        if node.value in (10_000, 10_000.0):
            return 4
        if node.value == 0.01:
            return -2
        if node.value == 0.0001:
            return -4
    return None


def _analyze_pct_dimensions(node: ast.AST, inputs: Mapping[str, Figure]) -> tuple[int, bool, bool, bool]:
    """Return ``(pct_exp, valid, has_pct, has_explicit_scale)`` tracking exact powers of 10 from raw percent (10^2)
    and bps (10^4) inputs across every multiplicative and additive term in ``node`` (M-5)."""
    if isinstance(node, ast.Name):
        fig = inputs.get(node.id)
        if fig is not None:
            if fig.kind == "percent":
                return 2, True, True, False
            if fig.kind == "bps":
                return 4, True, True, False
        return 0, True, False, False
    if isinstance(node, ast.Constant):
        return 0, True, False, False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _analyze_pct_dimensions(node.operand, inputs)
    if isinstance(node, ast.BinOp):
        le, lv, lp, ls = _analyze_pct_dimensions(node.left, inputs)
        re_, rv, rp, rs = _analyze_pct_dimensions(node.right, inputs)
        hp, hs = lp or rp, ls or rs
        if not (lv and rv):
            return 0, False, hp, hs
        if isinstance(node.op, (ast.Add, ast.Sub)):
            if le == re_:
                return le, True, hp, hs
            l_num, r_num = _num_literal(node.left), _num_literal(node.right)
            if l_num == 0:
                return re_, True, hp, hs
            if r_num == 0:
                return le, True, hp, hs
            if not lp and l_num == 100 and re_ == 2:
                return 2, True, hp, hs
            if not rp and r_num == 100 and le == 2:
                return 2, True, hp, hs
            return 0, False, hp, hs
        if isinstance(node.op, ast.Mult):
            sc_r = _scale_const_exp(node.right)
            if lp and sc_r is not None:
                return le + sc_r, True, True, True
            sc_l = _scale_const_exp(node.left)
            if rp and sc_l is not None:
                return re_ + sc_l, True, True, True
            return le + re_, True, hp, hs
        if isinstance(node.op, ast.Div):
            sc_r = _scale_const_exp(node.right)
            if lp and sc_r is not None:
                return le - sc_r, True, True, True
            sc_l = _scale_const_exp(node.left)
            if rp and sc_l is not None:
                return sc_l - re_, True, True, True
            return le - re_, True, hp, hs
        if isinstance(node.op, ast.Pow):
            if rp:
                return 0, False, True, hs
            if not lp:
                return 0, True, False, hs
            if le == 0:
                return 0, True, True, hs
            rn = _num_literal(node.right)
            if rn is not None and rn == int(rn):
                return le * int(rn), True, True, hs
            return 0, False, True, hs
        return 0, False, hp, hs
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args:
        if node.func.id in ("abs", "round"):
            return _analyze_pct_dimensions(node.args[0], inputs)
        if node.func.id in ("min", "max", "sum", "avg", "mean"):
            sub_res = [_analyze_pct_dimensions(a, inputs) for a in node.args]
            hp = any(x[2] for x in sub_res)
            hs = any(x[3] for x in sub_res)
            if all(x[1] for x in sub_res) and len({x[0] for x in sub_res}) == 1:
                return sub_res[0][0], True, hp, hs
            return 0, False, hp, hs
        if node.func.id == "sqrt" and len(node.args) == 1:
            ae, av, ap, as_ = _analyze_pct_dimensions(node.args[0], inputs)
            if av and ae % 2 == 0:
                return ae // 2, True, ap, as_
            return 0, False, ap, as_
    sub_vals = [_analyze_pct_dimensions(ch, inputs) for ch in ast.iter_child_nodes(node)]
    return 0, False, any(x[2] for x in sub_vals), any(x[3] for x in sub_vals)


def _equals(
    claimed: Figure,
    result: Decimal,
    inputs: Mapping[str, Figure],
    expression: str = "",
    input_quotes: Sequence[str] = (),
    input_ctxs: Sequence[TableRowContext | None] = (),
    *,
    percent_inputs_scaled: bool = False,
) -> bool:
    """Whether ``result`` rounds to the figure as written.

    H1: For a ratio of non-percent inputs (like ``(b - a) / a`` = 0.25) or fraction-scaled percent inputs,
    accept ONLY ``result * 100`` (25%) — NEVER also ``result`` (0.25%) which is 100x wrong!
    """
    if claimed.kind == "amount" and claimed.currency:
        in_currencies = {v.currency for v in inputs.values() if v.currency}
        if in_currencies and claimed.currency not in in_currencies:
            return False
    options = [result]
    if claimed.kind == "percent":
        has_percent_input = any(v.kind == "percent" for v in inputs.values())
        try:
            tree = ast.parse(expression.strip(), mode="eval").body
            nodes = list(ast.walk(tree))
            has_100 = any(isinstance(n, ast.Constant) and n.value == 100 for n in nodes)
            has_ratio = any(isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.Pow)) for n in nodes)
        except SyntaxError:
            has_100, has_ratio = True, False
        all_fractions = all(
            not v.has_unit and not v.has_currency and abs(v.value) < 1 and v.step < 1 for v in inputs.values()
        )
        if percent_inputs_scaled or (not has_percent_input and not has_100 and (has_ratio or all_fractions)):
            options = [result * 100]
    elif (
        claimed.kind == "amount"
        and claimed.has_unit
        and all(not v.has_unit and not v.has_currency for v in inputs.values())
    ):
        scales = {n for q in input_quotes for f in figures_in(q) for n in f.header_scales}
        scales |= {n for ctx in input_ctxs if ctx for n in ctx.header.scales}
        options += [result.scaleb(n) for n in sorted(scales)]
    elif (
        claimed.kind == "amount"
        and not claimed.has_unit
        and not claimed.has_currency
        and claimed.header_scales
    ):
        options += [result.scaleb(-n) for n in sorted(claimed.header_scales)]
    signs = (1, -1) if claimed.either_sign else (1,)
    return any(abs(o * s - claimed.value) <= claimed.step / 2 for o in options for s in signs)


def _show(value: Decimal) -> str:
    rounded = round(value, 4) if abs(value) < 1000 else round(value, 2)
    return f"{rounded.normalize():,f}"
