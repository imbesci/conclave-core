from __future__ import annotations

import ast

from session_svc.claims.code_check.export_paths import _SANDBOX_SAFE_INPLACE_METHODS
from session_svc.claims.code_check.python_methods import _SANDBOX_SAFE_READ_METHODS
from session_svc.claims.code_check.python_rules.keyword_arguments import _SANDBOX_SAFE_KWARGS
from session_svc.claims.code_check.python_rules.methods import (
    _SANDBOX_MUTATING_METHODS,
    _SANDBOX_SAFE_UNT_METHODS,
)
from session_svc.claims.code_check.python_rules.scales import _SANDBOX_SCALES
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import _str_is_forged_label
from session_svc.claims.code_check.syntax import _num_literal


class MethodResults:
    def _eval_untainted_method(self, node: ast.Call, fn_name, root_var) -> _Taint:
        if fn_name == "get" and root_var is not None and root_var in self.empty_containers:
            default_node = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
            )
            if default_node is not None and _num_literal(default_node) == 0:
                return "zero"
        if (
            fn_name == "col"
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "polars"
            and node.args
            and all(
                isinstance(a, ast.Constant) and isinstance(a.value, str) and not _str_is_forged_label(a.value)
                for a in node.args
            )
            and not node.keywords
        ):
            return "expr"
        if fn_name == "add" and root_var is not None and root_var not in self.imported:
            val_args = [*node.args, *(kw.value for kw in node.keywords)]
            if (
                val_args
                and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args)
                and root_var in self.empty_containers
            ):
                self.taint[root_var] = "data"
                self.empty_containers.discard(root_var)
            else:
                self._untaint_with_aliases(root_var)
            return "none"
        if fn_name == "info":
            self.rejected = True
            return "none"
        if fn_name in ("close", "seek", "sort", "reverse", "clear"):
            if fn_name == "sort":
                key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                if key_kw is not None and not self._validate_sort_key_cb(key_kw, receiver_root=root_var):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"
        if root_var is not None and root_var in self.imported:
            return self._eval_func_args(fn_name, node)
        if (
            fn_name not in _SANDBOX_SAFE_UNT_METHODS
            and fn_name not in _SANDBOX_SAFE_READ_METHODS
            and fn_name not in _SANDBOX_MUTATING_METHODS
            and fn_name not in _SANDBOX_SAFE_INPLACE_METHODS
        ):
            self.rejected = True
        return "none"

    def _eval_in_place_method(self, node: ast.Call, fn_name, root_var, is_inplace) -> _Taint:
        val_args = [*node.args, *(kw.value for kw in node.keywords if kw.arg != "inplace")]
        res_t: _Taint = "none"
        if fn_name == "fillna" and len(val_args) == 1 and _num_literal(val_args[0]) == 0:
            res_t = "data"
        elif fn_name in ("mul", "multiply", "div", "divide", "truediv") and len(val_args) == 1:
            num = _num_literal(val_args[0])
            if (num is not None and abs(num) in _SANDBOX_SCALES) or self.eval_expr(
                val_args[0]
            ) in _USABLE_TAINT:
                res_t = "data"
        elif fn_name == "add" and root_var is not None and len(val_args) == 1:
            if self.eval_expr(val_args[0]) in _USABLE_TAINT:
                res_t = "data"
            else:
                self._untaint_with_aliases(root_var)
                res_t = "none"
        elif fn_name in ("merge", "join"):
            ok_m = True
            for a in node.args:
                if self.eval_expr(a) not in _USABLE_TAINT and not (
                    isinstance(a, ast.Constant) and isinstance(a.value, (str, bool, type(None)))
                ):
                    ok_m = False
            for kw in node.keywords:
                if kw.arg in _SANDBOX_SAFE_KWARGS:
                    continue
                if self.eval_expr(kw.value) not in _USABLE_TAINT and not (
                    isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (str, bool, type(None)))
                ):
                    ok_m = False
            res_t = "data" if ok_m else "none"
        else:
            res_t = self._check_fill_arguments(node, fn_name, val_args, root_var, res_t)
        if is_inplace and root_var is not None:
            if res_t not in _USABLE_TAINT:
                self._untaint_with_aliases(root_var)
            else:
                self.taint[root_var] = res_t
        return res_t
