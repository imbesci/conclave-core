from __future__ import annotations

import ast
import re

from session_svc.claims.code_check.flow.unit_keys import _is_unit_field_fval
from session_svc.claims.code_check.python_methods import _SANDBOX_STRICT_MUTATOR_ATTRS
from session_svc.claims.code_check.python_rules.forbidden import _SANDBOX_FORBIDDEN_ATTRS
from session_svc.claims.code_check.python_rules.scales import _SANDBOX_RATE_SCALES, _SANDBOX_SCALES
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _FMT_SPEC_MOD_RE,
    _SAFE_FSTR_SPEC_RE,
    _fmt_str_has_bad_digits,
)
from session_svc.claims.code_check.syntax import (
    _flatten_add_chain,
    _is_plain_str_decoration,
    _num_literal,
    _root_name,
)


class Expressions:
    def _eval_compound_expr(self, node: ast.AST) -> _Taint:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if not node.elts:
                return "none"
            vals = [self.eval_expr(e) for e in node.elts]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Dict):
            self._record_dict_unit_keys(node)
            if not node.values:
                return "none"
            for k in node.keys:
                if k is not None and self._ast_has_forged_literal(k, allow_ident_str=True):
                    return "none"
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._eval_comp(node.elt, node.generators)
        if isinstance(node, ast.DictComp):
            return self._eval_comp(node.value, node.generators, key=node.key)
        if isinstance(node, ast.NamedExpr):
            t = self.eval_expr(node.value)
            self._set_var(node.target.id, t, node.value)
            self.walrus_vars.add(node.target.id)
            return t
        if isinstance(node, ast.JoinedStr):
            fvals = [v for v in node.values if isinstance(v, ast.FormattedValue)]
            if not fvals:
                return "none"
            for idx_v, v in enumerate(node.values):
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    adj_l = idx_v > 0 and isinstance(node.values[idx_v - 1], ast.FormattedValue)
                    adj_r = idx_v + 1 < len(node.values) and isinstance(
                        node.values[idx_v + 1], ast.FormattedValue
                    )
                    if adj_l and adj_r and v.value in ("", ".", ","):
                        return "none"
                    if _fmt_str_has_bad_digits(v.value, adj_left=adj_l, adj_right=adj_r):
                        return "none"
                elif (
                    isinstance(v, ast.FormattedValue)
                    and idx_v > 0
                    and isinstance(node.values[idx_v - 1], ast.FormattedValue)
                ):
                    prev_fv = node.values[idx_v - 1]

                    def _is_tabular_col_pad(fv_node: ast.FormattedValue, want_align: str) -> bool:
                        if fv_node.format_spec is None or not (
                            isinstance(fv_node.format_spec, ast.JoinedStr)
                            and all(
                                isinstance(x, ast.Constant) and isinstance(x.value, str)
                                for x in fv_node.format_spec.values
                            )
                        ):
                            return False
                        sp_s = "".join(
                            str(x.value) for x in fv_node.format_spec.values if isinstance(x, ast.Constant)
                        )
                        m_al = re.match(r"^[ \t]?([<>^])([1-9]\d?)", sp_s)
                        return bool(m_al and m_al.group(1) in (want_align, "^") and int(m_al.group(2)) >= 4)

                    if _is_unit_field_fval(prev_fv, self) == _is_unit_field_fval(v, self) and not (
                        _is_tabular_col_pad(prev_fv, "<") or _is_tabular_col_pad(v, ">")
                    ):
                        return "none"
            for fv in fvals:
                if fv.format_spec is not None:
                    if not (
                        isinstance(fv.format_spec, ast.JoinedStr)
                        and all(
                            isinstance(x, ast.Constant) and isinstance(x.value, str)
                            for x in fv.format_spec.values
                        )
                    ):
                        return "none"
                    spec_str = "".join(
                        str(x.value) for x in fv.format_spec.values if isinstance(x, ast.Constant)
                    )
                    if spec_str and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_str):
                        return "none"
                if self.eval_expr(fv.value) not in _USABLE_TAINT:
                    return "none"
            return "data"
        if isinstance(node, ast.BinOp):
            return self._eval_binop(node)
        if isinstance(node, ast.Call):
            return self._eval_call(node)
        return "none"

    def eval_expr(self, node: ast.AST) -> _Taint:
        if self.rejected or not self._tick():
            return "none"
        if isinstance(node, ast.Constant):
            return "none"
        if isinstance(node, ast.Name):
            if node.id in self.assigned:
                return self.taint.get(node.id, "none")
            if node.id in self.imported or node.id in _PY_BUILTINS or node.id in self.helper_fns:
                return "none"
            return "data"
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, (ast.UAdd, ast.USub, ast.Invert)):
                t = self.eval_expr(node.operand)
                if t == "expr":
                    return "expr"
                if isinstance(node.op, (ast.UAdd, ast.USub)) and t in _USABLE_TAINT:
                    return t
            return "none"
        if isinstance(node, ast.Attribute):
            if node.attr in _SANDBOX_FORBIDDEN_ATTRS:
                self.rejected = True
                return "none"
            if node.attr in _SANDBOX_STRICT_MUTATOR_ATTRS:
                r = _root_name(node.value)
                if r in self.imported or r in _PY_BUILTINS:
                    self.rejected = True
                else:
                    for sym in self._collect_all_roots(node.value):
                        self._untaint_with_aliases(sym)
                return "none"
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.Subscript):
            self.eval_expr(node.slice)
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.IfExp):
            self.eval_expr(node.test)
            bt, ot = self.eval_expr(node.body), self.eval_expr(node.orelse)
            return "data" if (bt in _USABLE_TAINT and ot in _USABLE_TAINT) else "none"
        if isinstance(node, ast.BoolOp):
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Compare):
            lt_c = self.eval_expr(node.left)
            comp_ts = [self.eval_expr(comp) for comp in node.comparators]
            if lt_c == "expr" or any(ct == "expr" for ct in comp_ts):
                all_ok_c = True
                for nd, nt in ((node.left, lt_c), *zip(node.comparators, comp_ts, strict=True)):
                    if nt in ("expr", *_USABLE_TAINT):
                        continue
                    if isinstance(nd, ast.Constant) and (
                        nd.value is None or isinstance(nd.value, (bool, str, int, float))
                    ):
                        continue
                    all_ok_c = False
                    break
                if all_ok_c:
                    return "expr"
            return "none"
        return self._eval_compound_expr(node)

    def _eval_comp(
        self, elt: ast.AST, generators: list[ast.comprehension], *, key: ast.AST | None = None
    ) -> _Taint:
        sub = self._clone()
        sub.ever_untainted = set()
        sub.walrus_vars = set()
        any_iter_tainted = False
        for gen in generators:
            it = sub.eval_expr(gen.iter)
            if it in _USABLE_TAINT:
                any_iter_tainted = True
            iter_roots = sub._collect_all_roots(gen.iter)
            sub._assign_target(gen.target, "data" if it in _USABLE_TAINT else "none")
            if iter_roots:
                for tn in ast.walk(gen.target):
                    if isinstance(tn, ast.Name):
                        sub.container_owners.setdefault(tn.id, set()).update(iter_roots)
            for cond in gen.ifs:
                sub.eval_expr(cond)
        key_ok = True
        if key is not None:
            key_ok = sub._is_safe_subscript_key(key)
        elt_t = sub.eval_expr(elt)
        if sub.rejected:
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for bad_v in sub.ever_untainted:
            self._untaint_with_aliases(bad_v)
        for wv in sub.walrus_vars:
            self._set_var(wv, sub.taint.get(wv, "none"))
        if not key_ok:
            return "none"
        if elt_t in _USABLE_TAINT:
            return "data"
        if any_iter_tainted and _num_literal(elt) == 1:
            return "data"
        return "none"

    def _combine_operand_taints(self, node: ast.BinOp, lt, rt, ln, rn) -> _Taint:
        if isinstance(node.op, (ast.Add, ast.Sub)):
            if lt == "expr" or rt == "expr":
                if (lt in ("expr", *_USABLE_TAINT) and rt in ("expr", *_USABLE_TAINT)) or (
                    (lt == "expr" and rn in (0, 1)) or (rt == "expr" and ln in (0, 1))
                ):
                    return "expr"
                return "none"
            if (lt == "zero" and rt in _USABLE_TAINT) or (rt == "zero" and lt in _USABLE_TAINT):
                return "data"
            if lt in _USABLE_TAINT and rt in _USABLE_TAINT:
                return "data"
            if isinstance(node.op, ast.Sub):
                if lt in ("ratio", "factor_pow") and rn == 1:
                    return "rate"
                if ln == 1 and rt in ("ratio", "factor_pow"):
                    return "rate"
                if ln == 1 and rt in _USABLE_TAINT:
                    return "factor"
                return "none"
            if (lt in _USABLE_TAINT and rn == 1) or (rt in _USABLE_TAINT and ln == 1):
                return "factor"
            return "none"

        if isinstance(node.op, (ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)):
            if isinstance(node.op, ast.Mult) and (
                self._is_str_expr(node.left) or self._is_str_expr(node.right)
            ):
                return "none"
            if ln == 0 or rn == 0:
                return "none"
            if lt == "expr" or rt == "expr":
                other_t, other_n = (rt, rn) if lt == "expr" else (lt, ln)
                if other_t in ("expr", *_USABLE_TAINT) or (
                    other_n is not None and abs(other_n) in _SANDBOX_SCALES
                ):
                    return "expr"
                return "none"
            if lt != "none" and rt != "none":
                if isinstance(node.op, ast.Mult):
                    return "data"
                return "ratio" if (lt in _USABLE_TAINT and rt in _USABLE_TAINT) else "data"
            tainted, num = (lt, rn) if lt != "none" else (rt, ln)
            if tainted in ("none", "factor", "factor_pow", "zero") or num is None:
                return "none"
            if tainted == "rate":
                return "rate" if abs(num) in _SANDBOX_RATE_SCALES else "none"
            return "data" if abs(num) in _SANDBOX_SCALES else "none"

        if isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor)):
            if (
                (lt == "expr" or rt == "expr")
                and lt in ("expr", *_USABLE_TAINT)
                and rt in ("expr", *_USABLE_TAINT)
            ):
                return "expr"
            return "none"

        if isinstance(node.op, ast.Pow):
            if lt == "none" or rn == 0:
                return "none"
            if lt == "factor":
                return "factor_pow"
            if lt == "ratio":
                return "factor_pow"
            return "data" if lt in _USABLE_TAINT else "none"

        return "none"

    def _eval_binop(self, node: ast.BinOp) -> _Taint:
        if isinstance(node.op, (ast.Sub, ast.Div, ast.FloorDiv)) and self._canon_key(
            node.left
        ) == self._canon_key(node.right):
            return "none"
        if isinstance(node.op, ast.Add) and (self._is_str_expr(node.left) or self._is_str_expr(node.right)):
            parts = _flatten_add_chain(node)
            has_tainted_part = False
            for idx_p, part in enumerate(parts):
                is_lit = _is_plain_str_decoration(part)
                if is_lit:
                    adj_l = idx_p > 0 and not _is_plain_str_decoration(parts[idx_p - 1])
                    adj_r = idx_p + 1 < len(parts) and not _is_plain_str_decoration(parts[idx_p + 1])
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        if adj_l and adj_r and part.value in ("", ".", ","):
                            return "none"
                        if _fmt_str_has_bad_digits(part.value, adj_left=adj_l, adj_right=adj_r):
                            return "none"
                else:
                    if idx_p > 0 and not _is_plain_str_decoration(parts[idx_p - 1]):
                        return "none"
                    if self.eval_expr(part) not in _USABLE_TAINT:
                        return "none"
                    has_tainted_part = True
            return "data" if has_tainted_part else "none"
        lt, rt = self.eval_expr(node.left), self.eval_expr(node.right)
        ln, rn = _num_literal(node.left), _num_literal(node.right)

        if (
            isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            fmt_s = node.left.value
            if len(fmt_s) > 8_192:
                return "none"
            real_specs = [m for m in _FMT_SPEC_MOD_RE.finditer(fmt_s) if m.group(0) != "%%"]
            if not real_specs:
                return "none"
            cur_p = 0
            for idx_s, m_s in enumerate(real_specs):
                seg = fmt_s[cur_p : m_s.start()].replace("%%", "%")
                if idx_s > 0 and seg in ("", ".", ","):
                    return "none"
                if _fmt_str_has_bad_digits(seg, adj_left=idx_s > 0, adj_right=True):
                    return "none"
                cur_p = m_s.end()
            tail_seg = fmt_s[cur_p:].replace("%%", "%")
            if _fmt_str_has_bad_digits(tail_seg, adj_left=True, adj_right=False):
                return "none"
            return "data" if rt in _USABLE_TAINT else "none"

        return self._combine_operand_taints(node, lt, rt, ln, rn)
