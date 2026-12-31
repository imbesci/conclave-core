from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from session_svc.claims.evidence.figures import Figure
from session_svc.claims.inline_math.vocabulary import _INLINE_GRAMMAR_WORDS
from session_svc.claims.periods.patterns import (
    _CALC_NUMERIC_TYPES,
    _CALC_UNIT_PAREN_RE,
    _INLINE_ANNUAL_CUE_RE,
    _INLINE_SUBANNUAL_WORD_RE,
)


@dataclass(frozen=True)
class CalculatorIdentity:
    """One deterministic binary identity ``target = lhs op rhs`` compiled from a governed Calculator document.

    Replaces any hardcoded domain allowlist so Stage-1 Strategy A works for arbitrary tenant/domain formulas
    (credit, SaaS, real estate, operations, healthcare, etc.) strictly under Calculator Library governance.
    """

    calc_id: str
    output_name: str
    op: Literal["+", "-", "*", "/"]
    target_tokens: frozenset[frozenset[str]]
    lhs_tokens: frozenset[frozenset[str]]
    rhs_tokens: frozenset[frozenset[str]]
    lhs_kind: str = ""
    rhs_kind: str = ""
    output_kind: str = ""
    require_annual: bool = False
    guard: Literal["", "rhs_gt_0", "rhs_ne_0"] = ""
    label_ids: tuple[int, ...] = ()
    calc_db_id: str = ""


def _calc_label_token_sets(name: str, label: str) -> frozenset[frozenset[str]]:
    """Build exact closed non-grammar token sets from a calculator symbol's `name` and `label`.

    M3: NEVER strips semantic qualifiers in parentheses like ``Debt (net of cash)``; ONLY strips trailing pure
    unit/scale hints such as ``Revenue ($M)`` or ``Cap Rate (%)``.
    """
    candidates: list[str] = []
    if name:
        candidates.append(name.replace("_", " "))
    if label:
        candidates.append(label)
        stripped_unit = _CALC_UNIT_PAREN_RE.sub("", label).strip()
        if stripped_unit and stripped_unit != label:
            candidates.append(stripped_unit)
    out: set[frozenset[str]] = set()
    for text in candidates:
        toks = frozenset(
            m.group(0).casefold()
            for m in re.finditer(r"[^\W_]+", text)
            if m.group(0).casefold() not in _INLINE_GRAMMAR_WORDS
        )
        if toks:
            out.add(toks)
    return frozenset(out)


def _figure_matches_calc_kind(fig: Figure, calc_kind: str) -> bool:
    if not calc_kind:
        return True
    if calc_kind == "percent":
        return fig.kind == "percent"
    if calc_kind == "bps":
        return fig.kind == "bps"
    if calc_kind == "multiple":
        return fig.kind == "multiple"
    if calc_kind == "currency":
        return fig.kind == "amount" and bool(fig.currency)
    if calc_kind == "number":
        return fig.kind == "amount" and not fig.currency
    return False


def _is_zero_num_ast(node: Any) -> bool:
    return isinstance(node, tuple) and len(node) >= 2 and node[0] == "num" and node[1] == 0.0


def _unwrap_zero_div_guard(ast_node: Any) -> tuple[Any, Literal["", "rhs_gt_0", "rhs_ne_0"]]:
    """M2: Unwrap ONLY an explicit denominator zero-guard ``if(denom > 0, a / b, 0)`` or ``if(denom != 0, a / b, 0)``
    where the guarded variable matches the division's RHS operand and the fallback is literal ``0``."""
    if not (
        isinstance(ast_node, tuple)
        and len(ast_node) == 3
        and ast_node[0] == "call"
        and ast_node[1] == "if"
        and isinstance(ast_node[2], tuple)
        and len(ast_node[2]) == 3
        and _is_zero_num_ast(ast_node[2][2])
    ):
        return ast_node, ""
    cond, true_br, _false_br = ast_node[2]
    if not (
        isinstance(true_br, tuple)
        and len(true_br) == 4
        and true_br[0] == "op"
        and true_br[1] == "/"
        and isinstance(true_br[2], tuple)
        and true_br[2][0] == "name"
        and isinstance(true_br[3], tuple)
        and true_br[3][0] == "name"
    ):
        return ast_node, ""
    denom_name = true_br[3][1]
    if not (isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "op"):
        return ast_node, ""
    cop, cl, cr = cond[1], cond[2], cond[3]
    is_denom_l = isinstance(cl, tuple) and cl == ("name", denom_name)
    is_denom_r = isinstance(cr, tuple) and cr == ("name", denom_name)
    if (cop == ">" and is_denom_l and _is_zero_num_ast(cr)) or (
        cop == "<" and _is_zero_num_ast(cl) and is_denom_r
    ):
        return true_br, "rhs_gt_0"
    if cop == "!=" and ((is_denom_l and _is_zero_num_ast(cr)) or (_is_zero_num_ast(cl) and is_denom_r)):
        return true_br, "rhs_ne_0"
    return ast_node, ""


def _collect_names_and_units(
    inputs_list,
    formulas_list,
    sym_tokens: dict[str, frozenset[frozenset[str]]],
    sym_kind: dict[str, str],
    sym_annual: dict[str, bool],
    sym_subannual: dict[str, bool],
) -> None:
    for item in inputs_list:
        if not isinstance(item, dict):
            continue
        nm = str(item.get("name") or "").strip()
        tp = str(item.get("type") or "number").strip().lower()
        if not nm or tp not in _CALC_NUMERIC_TYPES:
            continue
        lbl = str(item.get("label") or "").strip()
        note = str(item.get("note") or "").strip()
        tsets = _calc_label_token_sets(nm, lbl)
        if tsets:
            sym_tokens[nm] = tsets
            sym_kind[nm] = tp
            meta_txt = f"{nm.replace('_', ' ')} {lbl} {note}"
            sym_annual[nm] = bool(_INLINE_ANNUAL_CUE_RE.search(meta_txt))
            sym_subannual[nm] = bool(_INLINE_SUBANNUAL_WORD_RE.search(meta_txt))

    for item in formulas_list:
        nm = str(item.get("name") or "").strip()
        fmt = str(item.get("format") or "").strip().lower()
        if not nm or (fmt and fmt not in _CALC_NUMERIC_TYPES):
            continue
        lbl = str(item.get("label") or "").strip()
        note = str(item.get("note") or "").strip()
        tsets = _calc_label_token_sets(nm, lbl)
        if tsets:
            sym_tokens[nm] = tsets
            sym_kind[nm] = fmt
            meta_txt = f"{nm.replace('_', ' ')} {lbl} {note}"
            sym_annual[nm] = bool(_INLINE_ANNUAL_CUE_RE.search(meta_txt))
            sym_subannual[nm] = bool(_INLINE_SUBANNUAL_WORD_RE.search(meta_txt))


def identities_from_calculator(
    doc: dict[str, Any],
    *,
    calc_id: str = "",
    calc_db_id: str = "",
    label_ids: Sequence[int] = (),
) -> list[CalculatorIdentity]:
    """Compile binary ``target = lhs op rhs`` identities from a Calculator document using ``calculators.formula.parser.parse``."""
    from session_svc.calculators.formula import grammar, parser

    if not isinstance(doc, dict):
        return []
    raw_inputs = doc.get("inputs")
    raw_formulas = doc.get("formulas")
    inputs_list = raw_inputs if isinstance(raw_inputs, list) else []
    formulas_list = [f for f in raw_formulas if isinstance(f, dict)] if isinstance(raw_formulas, list) else []

    sym_tokens: dict[str, frozenset[frozenset[str]]] = {}
    sym_kind: dict[str, str] = {}
    sym_annual: dict[str, bool] = {}
    sym_subannual: dict[str, bool] = {}

    _collect_names_and_units(inputs_list, formulas_list, sym_tokens, sym_kind, sym_annual, sym_subannual)

    out: list[CalculatorIdentity] = []
    cid = calc_id or str(doc.get("title") or "calculator")
    norm_labels = tuple(sorted({int(x) for x in label_ids}))
    doc_subannual = bool(_INLINE_SUBANNUAL_WORD_RE.search(str(doc.get("title") or "")))
    for item in formulas_list:
        nm = str(item.get("name") or "").strip()
        raw_expr = str(item.get("formula") or "").strip()
        if not nm or not raw_expr or nm not in sym_tokens:
            continue
        try:
            ast_node = parser.parse(raw_expr)
        except (grammar.FormulaError, ValueError, TypeError):
            continue
        ast_node, guard = _unwrap_zero_div_guard(ast_node)
        if (
            isinstance(ast_node, tuple)
            and len(ast_node) == 4
            and ast_node[0] == "op"
            and ast_node[1] in ("+", "-", "*", "/")
            and isinstance(ast_node[2], tuple)
            and ast_node[2][0] == "name"
            and isinstance(ast_node[3], tuple)
            and ast_node[3][0] == "name"
        ):
            op = ast_node[1]
            a_nm, b_nm = str(ast_node[2][1]), str(ast_node[3][1])
            if a_nm == b_nm or a_nm not in sym_tokens or b_nm not in sym_tokens:
                continue
            explicit_sub = (
                doc_subannual
                or sym_subannual.get(nm, False)
                or sym_subannual.get(a_nm, False)
                or sym_subannual.get(b_nm, False)
            )
            req_annual = (
                sym_annual.get(a_nm, False)
                or sym_annual.get(b_nm, False)
                or (op == "/" and sym_kind.get(nm, "") == "multiple" and not explicit_sub)
            )
            out.append(
                CalculatorIdentity(
                    calc_id=cid,
                    output_name=nm,
                    op=op,
                    target_tokens=sym_tokens[nm],
                    lhs_tokens=sym_tokens[a_nm],
                    rhs_tokens=sym_tokens[b_nm],
                    lhs_kind=sym_kind.get(a_nm, ""),
                    rhs_kind=sym_kind.get(b_nm, ""),
                    output_kind=sym_kind.get(nm, ""),
                    require_annual=req_annual,
                    guard=guard,
                    label_ids=norm_labels,
                    calc_db_id=calc_db_id,
                )
            )
    return out
