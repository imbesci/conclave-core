from __future__ import annotations

import ast
import re

from session_svc.claims.code_check.python_rules.methods import _SANDBOX_FILTER_PREDICATE_METHODS
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _FMT_SPEC_BRACE_RE,
    _SAFE_FSTR_SPEC_RE,
    _fmt_str_has_bad_digits,
)
from session_svc.claims.code_check.syntax import _SAFE_ADJ_UNIT_FIELDS, _num_literal


class ValueCalls:
    def _eval_format_call(self, node: ast.Call) -> _Taint:
        vals = [self.eval_expr(a) for a in node.args] + [self.eval_expr(kw.value) for kw in node.keywords]
        if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
            return "none"
        fmt_str = node.func.value.value
        if len(fmt_str) > 8_192:
            return "none"
        masked = fmt_str.replace("{{", "\x00").replace("}}", "\x01")
        if "{" not in masked:
            return "none"
        fields = list(_FMT_SPEC_BRACE_RE.finditer(masked))
        if not fields:
            return "none"
        cur_f = 0
        for idx_f, mf in enumerate(fields):
            seg = masked[cur_f : mf.start()].replace("\x00", "{").replace("\x01", "}")
            if "{" in seg or "}" in seg:
                return "none"
            if idx_f > 0 and seg in ("", ".", ","):
                return "none"
            if _fmt_str_has_bad_digits(seg, adj_left=idx_f > 0, adj_right=True):
                return "none"
            inner = mf.group(0)[1:-1]
            if ":" in inner:
                spec_s = inner.split(":", 1)[1]
                if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                    return "none"
            cur_f = mf.end()
        tail_f = masked[cur_f:].replace("\x00", "{").replace("\x01", "}")
        if "{" in tail_f or "}" in tail_f or _fmt_str_has_bad_digits(tail_f, adj_left=True, adj_right=False):
            return "none"
        return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"

    def _eval_join_call(self, node: ast.Call) -> _Taint:
        vals = [self.eval_expr(a) for a in node.args] + [self.eval_expr(kw.value) for kw in node.keywords]
        if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
            return "none"
        sep_s = node.func.value.value
        if sep_s == "" or "." in sep_s or re.search(r"\d", sep_s):
            return "none"
        if sep_s == "," and any(
            isinstance(sub_n, (ast.JoinedStr, ast.List, ast.Tuple))
            and any(
                self._is_str_expr(e)
                for e in (sub_n.elts if isinstance(sub_n, (ast.List, ast.Tuple)) else [sub_n])
            )
            for a in node.args
            for sub_n in ast.walk(a)
        ):
            return "none"
        return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"

    def _eval_container_change(self, node: ast.Call, fn_name, obj_t, root_var) -> _Taint:
        if (
            fn_name == "insert"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and node.args[1].value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
        ):
            self.mutated_unit_fields.add(node.args[1].value.strip().casefold())
        if fn_name in ("update", "setdefault"):
            for a_u in node.args:
                self._record_dict_unit_keys(a_u)
            for kw_u in node.keywords:
                if kw_u.arg and kw_u.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(kw_u.arg.strip().casefold())
        vals = [self.eval_expr(a) for a in node.args] + [self.eval_expr(kw.value) for kw in node.keywords]
        if (
            vals
            and all(v in _USABLE_TAINT for v in vals)
            and (root_var in self.empty_containers or obj_t in _USABLE_TAINT)
        ):
            self.taint[root_var] = "data"
            self.empty_containers.discard(root_var)
            for a_node in (*node.args, *(kw.value for kw in node.keywords)):
                self.container_owners.setdefault(root_var, set()).update(self._collect_all_roots(a_node))
        else:
            self._untaint_with_aliases(root_var)
        if fn_name != "setdefault":
            self._last_call_is_void = True
        return self.taint.get(root_var, "none") if fn_name == "setdefault" else "none"

    def _eval_simple_method(self, node: ast.Call, allow_top_print: bool, fn_name, root_var):
        if fn_name == "reverse" or (
            fn_name == "sort"
            and not node.args
            and not any(
                kw.arg in ("by", "descending", "nulls_last", "maintain_order") for kw in node.keywords
            )
        ):
            if fn_name == "sort":
                key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                if key_kw is not None and not self._validate_sort_key_cb(key_kw, receiver_root=root_var):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"
        if fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if isinstance(a, ast.Lambda) or (
                    isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                ):
                    self._inspect_callback(a, receiver_root=root_var)
                    return "none"
                self.eval_expr(a)
            return "data"
        if fn_name == "info":
            buf_kw = next(
                (kw.value for kw in node.keywords if kw.arg == "buf"),
                node.args[1] if len(node.args) >= 2 else None,
            )
            if buf_kw is not None and not (isinstance(buf_kw, ast.Constant) and buf_kw.value is None):
                self.rejected = True
                return "none"
            if not allow_top_print:
                self.rejected = True
                return "none"
            self.has_tainted_output = True
            self._last_call_is_void = True
            return "none"
        if fn_name in ("commit", "rollback", "close", "seek"):
            if fn_name in ("commit", "rollback") and (node.args or node.keywords):
                self.rejected = True
                return "none"
            self._last_call_is_void = True
            return "none"
        if fn_name in (
            "assign",
            "agg",
            "aggregate",
            "rename",
            "to_frame",
            "reset_index",
            "set_axis",
            "add_prefix",
            "add_suffix",
        ):
            for a_u in node.args:
                self._record_unit_fields_in_ast(a_u)
            for kw_a in node.keywords:
                if kw_a.arg and kw_a.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(kw_a.arg.strip().casefold())
                self._record_unit_fields_in_ast(kw_a.value)
        if fn_name in ("get", "pop"):
            default_node = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
            )
            if default_node is not None:
                if isinstance(default_node, ast.Constant) and default_node.value is None:
                    return "data"
                if _num_literal(default_node) == 0:
                    return "data"
                return "data" if self.eval_expr(default_node) in _USABLE_TAINT else "none"
            return "data"
