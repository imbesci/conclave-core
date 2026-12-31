from __future__ import annotations

import ast

from session_svc.claims.code_check.export_paths import _FORBIDDEN_EXPORT_SEGMENTS
from session_svc.claims.code_check.flow.export_targets import _extract_export_path_str
from session_svc.claims.code_check.flow.sql_checks import _extract_const_sql_str
from session_svc.claims.code_check.python_rules.pandas_options import _SAFE_PANDAS_DISPLAY_ATTRS
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _FMT_SPEC_BRACE_RE,
    _FMT_SPEC_MOD_RE,
    _SAFE_FSTR_SPEC_RE,
    _str_has_suspicious_digits,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import (
    _SAFE_ADJ_UNIT_FIELDS,
    _is_empty_container,
    _num_literal,
    _root_name,
)


class Assignments:
    def _set_var(self, name: str, t: _Taint, rhs: ast.AST | None = None) -> None:
        self._clear_binding(name)
        self.assigned.add(name)
        self.taint[name] = t
        is_empty_init = False
        if rhs is not None:
            if isinstance(rhs, ast.Name) and rhs.id in ("print", "display", "open"):
                self.rejected = True
                return
            if isinstance(rhs, ast.Attribute):
                r_root = _root_name(rhs.value)
                if rhs.attr in ("display", "options") and (
                    r_root in self.imported or r_root in self.display_opt_vars
                ):
                    self.display_opt_vars.add(name)
                elif rhs.attr in ("set_option", "option_context") and r_root in self.imported:
                    self.option_setter_fns.add(name)
            elif isinstance(rhs, ast.Name):
                if rhs.id in self.display_opt_vars:
                    self.display_opt_vars.add(name)
                if rhs.id in self.option_setter_fns:
                    self.option_setter_fns.add(name)
            if isinstance(rhs, (ast.Dict, ast.DictComp, ast.List, ast.Tuple, ast.Set)) or (
                isinstance(rhs, ast.Call)
                and (
                    (
                        isinstance(rhs.func, ast.Name)
                        and (
                            rhs.func.id in ("dict", "list", "tuple", "set")
                            or rhs.func.id in self.helper_fns
                            or rhs.func.id in self.lambda_fns
                        )
                    )
                    or (isinstance(rhs.func, ast.Attribute) and rhs.func.attr in ("Series", "DataFrame"))
                )
            ):
                self.constructed_containers.add(name)
            if isinstance(rhs, ast.Name) and rhs.id in self.constructed_containers:
                self.constructed_containers.add(name)
            if isinstance(rhs, ast.Subscript) and (_root_name(rhs) in self.constructed_containers):
                self.constructed_containers.add(name)
            p_str = _extract_export_path_str(rhs, self)
            if p_str is not None and not any(
                seg in _FORBIDDEN_EXPORT_SEGMENTS
                for seg in p_str.replace("\\", "/").lower().split("/")
                if seg and seg != "."
            ):
                self.safe_path_str_vars[name] = p_str
            sql_s = _extract_const_sql_str(rhs, self)
            if sql_s is not None:
                self.sql_str_vars[name] = sql_s
            if self._is_safe_sqlite_conn_expr(rhs):
                self.safe_sqlite_conns.add(name)
            if self._is_inmem_duckdb_expr(rhs):
                self.inmem_duckdb_conns.add(name)
            if (
                isinstance(rhs, ast.Constant)
                and not isinstance(rhs.value, bool)
                and isinstance(rhs.value, int)
                and 0 <= rhs.value <= 1_000
            ):
                self.small_int_vars[name] = rhs.value
            if self._is_plot_expr(rhs):
                self.plot_objs.add(name)
            if self._is_str_expr(rhs):
                self.str_vars.add(name)
            if isinstance(rhs, ast.Lambda):
                self.lambda_fns[name] = rhs
            if self._is_stringio_cls_ref(rhs):
                self.stringio_cls.add(name)
            num = _num_literal(rhs)
            if num == 0:
                self.zero_vars.add(name)
                is_empty_init = True
            elif num == 1:
                self.one_vars.add(name)
                is_empty_init = True
            if _is_empty_container(rhs):
                self.empty_containers.add(name)
                is_empty_init = True
            if self._is_stringio_expr(rhs):
                self.stringio_vars.add(name)
            if self._is_path_expr(rhs):
                self.path_vars.add(name)
            if isinstance(rhs, ast.Name):
                self.aliases[name] = self.aliases.get(rhs.id, rhs.id)
                self.container_owners[name] = set(self.container_owners.get(rhs.id, {rhs.id})) | {rhs.id}
                if rhs.id in self.helper_fns:
                    self.helper_fns[name] = self.helper_fns[rhs.id]
                if rhs.id in self.lambda_fns:
                    self.lambda_fns[name] = self.lambda_fns[rhs.id]
            else:
                expanded = self._collect_all_roots(rhs)
                if expanded:
                    self.container_owners[name] = expanded
        if t == "none":
            self.ever_untainted.add(name)
            if not is_empty_init:
                self.non_init_untainted.add(name)

    def _untaint_with_aliases(self, vname: str) -> None:
        affected: set[str] = {vname}
        affected |= self.container_owners.get(vname, set())
        for alias_k, alias_vs in list(self.container_owners.items()):
            if alias_k in affected or (alias_vs & affected):
                affected.add(alias_k)
                affected |= alias_vs
        for sym in affected:
            self.assigned.add(sym)
            self.taint[sym] = "none"
            self.empty_containers.discard(sym)
            self.zero_vars.discard(sym)
            self.one_vars.discard(sym)
            self.ever_untainted.add(sym)
            self.non_init_untainted.add(sym)

    def _is_safe_float_format_expr(self, node: ast.AST) -> bool:
        """M3 + L-1: Allow benign numeric display formatters (`None`, `'{:,.1f}'.format`, `'%.1f'`,
        `lambda x: f'{x:,.1f}'`) while blocking forged display formatters (`lambda x: '$344.2M'`, `'$344.2M'.format`,
        `'{$344.2M}%.0f'`)."""
        if isinstance(node, ast.Constant) and node.value is None:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            s = node.value
            if len(s) > 64:
                return False
            real_specs = [m for m in _FMT_SPEC_MOD_RE.finditer(s) if m.group(0) != "%%"]
            if not real_specs:
                return False
            return not _str_has_suspicious_digits(_FMT_SPEC_MOD_RE.sub("", s))
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "format"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            s = node.value.value
            if len(s) > 64:
                return False
            fields = list(_FMT_SPEC_BRACE_RE.finditer(s))
            if not fields:
                return False
            for mf in fields:
                inner = mf.group(0)[1:-1]
                fld_name = inner.split(":", 1)[0].split("!", 1)[0]
                if fld_name not in ("", "0"):
                    return False
                if ":" in inner:
                    spec_s = inner.split(":", 1)[1]
                    if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                        return False
            return not _str_has_suspicious_digits(_FMT_SPEC_BRACE_RE.sub("", s))
        if isinstance(node, ast.Lambda) or (
            isinstance(node, ast.Name) and (node.id in self.helper_fns or node.id in self.lambda_fns)
        ):
            return self._inspect_callback(node) in _USABLE_TAINT
        return False

    def _is_safe_subscript_key(self, key: ast.AST) -> bool:
        """M1: Allow clean column names, tainted keys, loop indices, slices, and boolean row masks on subscript
        assignment, while blocking forged dict keys (`d['Revenue: $344.2M'] = n`, `d[3442/10] = n`)."""
        if isinstance(key, ast.Constant):
            if isinstance(key.value, str):
                return not _str_is_forged_label(key.value)
            if key.value is None or isinstance(key.value, bool):
                return True
            return isinstance(key.value, int) and key.value == 0
        if isinstance(key, ast.Slice):
            return all(
                bound is None
                or (isinstance(bound, ast.Constant) and isinstance(bound.value, int))
                or self._is_index_expr(bound)
                or self.eval_expr(bound) in _USABLE_TAINT
                for bound in (key.lower, key.upper, key.step)
            )
        if isinstance(key, ast.Tuple):
            return all(self._is_safe_subscript_key(e) for e in key.elts)
        if isinstance(key, ast.Compare):
            return self.eval_expr(key.left) in _USABLE_TAINT and not any(
                isinstance(c, ast.Constant) and isinstance(c.value, str) and _str_is_forged_label(c.value)
                for c in key.comparators
            )
        if self._is_index_expr(key):
            return True
        return self.eval_expr(key) in _USABLE_TAINT

    def _assign_target(self, target: ast.AST, t: _Taint, rhs: ast.AST | None = None) -> None:
        if isinstance(target, ast.Name):
            self._set_var(target.id, t, rhs)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(rhs, (ast.Tuple, ast.List)) and len(rhs.elts) == len(target.elts):
                evaluated = [(elt_r, self.eval_expr(elt_r)) for elt_r in rhs.elts]
                for elt_t, (elt_r, elt_val_t) in zip(target.elts, evaluated, strict=True):
                    self._assign_target(elt_t, elt_val_t, elt_r)
            else:
                rhs_roots = self._collect_all_roots(rhs) if rhs is not None else set()
                is_plot_unpack = rhs is not None and self._is_plot_expr(rhs)
                for elt in target.elts:
                    self._assign_target(elt, t)
                    if rhs_roots:
                        for n in ast.walk(elt):
                            if isinstance(n, ast.Name):
                                self.container_owners.setdefault(n.id, set()).update(rhs_roots)
                    if is_plot_unpack:
                        for n in ast.walk(elt):
                            if isinstance(n, ast.Name):
                                self.plot_objs.add(n.id)
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, t, rhs)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            vname = _root_name(target)
            if isinstance(target, ast.Attribute):
                is_direct_pd_display = (
                    isinstance(target.value, ast.Attribute)
                    and target.value.attr == "display"
                    and isinstance(target.value.value, ast.Attribute)
                    and target.value.value.attr == "options"
                    and isinstance(target.value.value.value, ast.Name)
                    and target.value.value.value.id in self.imported
                )
                if is_direct_pd_display:
                    is_safe_display_opt = (
                        target.attr in _SAFE_PANDAS_DISPLAY_ATTRS
                        and rhs is not None
                        and (
                            (
                                isinstance(rhs, ast.Constant)
                                and (rhs.value is None or isinstance(rhs.value, (int, bool)))
                            )
                            or _num_literal(rhs) is not None
                        )
                    ) or (
                        target.attr == "float_format"
                        and rhs is not None
                        and self._is_safe_float_format_expr(rhs)
                    )
                    if not is_safe_display_opt:
                        self.rejected = True
                    return
                if not (
                    isinstance(target.value, ast.Name) and self.taint.get(target.value.id) in _USABLE_TAINT
                ):
                    self.rejected = True
                    return
            elif vname is not None and (
                vname in self.imported or vname in _PY_BUILTINS or vname in self.display_opt_vars
            ):
                self.rejected = True
                return
            if vname is not None:
                if isinstance(target, ast.Subscript):
                    sl = target.slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                        fld = sl.value.strip().casefold()
                        if fld in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(fld)
                    elif (
                        not isinstance(sl, (ast.Slice, ast.Compare))
                        and not (isinstance(sl, ast.Constant) and isinstance(sl.value, int))
                        and not self._is_index_expr(sl)
                    ):
                        self.mutated_unit_fields.add("*")
                    if not self._is_safe_subscript_key(target.slice):
                        self._untaint_with_aliases(vname)
                        return
                if t in _USABLE_TAINT and (
                    vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                    if rhs is not None:
                        self.container_owners.setdefault(vname, set()).update(self._collect_all_roots(rhs))
                else:
                    self._untaint_with_aliases(vname)
