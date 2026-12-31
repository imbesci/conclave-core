from __future__ import annotations

import ast
from decimal import Decimal

from session_svc.claims.code_check.export_paths import _SANDBOX_SAFE_INPLACE_METHODS
from session_svc.claims.code_check.flow.export_calls import ExportCalls
from session_svc.claims.code_check.flow.loader_calls import LoaderAndDatabaseCalls
from session_svc.claims.code_check.flow.method_arguments import MethodArguments
from session_svc.claims.code_check.flow.method_results import MethodResults
from session_svc.claims.code_check.flow.print_calls import PrintAndSetupCalls
from session_svc.claims.code_check.flow.value_calls import ValueCalls
from session_svc.claims.code_check.python_methods import _SANDBOX_SAFE_READ_METHODS
from session_svc.claims.code_check.python_rules.forbidden import _SANDBOX_FORBIDDEN
from session_svc.claims.code_check.python_rules.methods import _SANDBOX_MUTATING_METHODS
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _SANDBOX_COL_SELECTOR_METHODS,
    _is_pure_non_numeric_bucket_cb,
    _str_has_suspicious_digits,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import _is_open_write, _num_literal, _root_name


class Calls(
    PrintAndSetupCalls, ExportCalls, LoaderAndDatabaseCalls, ValueCalls, MethodArguments, MethodResults
):
    def _eval_call(self, node: ast.Call, *, allow_top_print: bool = False) -> _Taint:
        self._last_call_is_void = False
        self._last_call_is_nonfinal_ok = False
        self._last_helper_has_non_none_ret = False
        if not isinstance(node.func, (ast.Name, ast.Attribute)):
            self.rejected = True
            return "none"
        fn_name = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        is_path_open = (
            isinstance(node.func, ast.Attribute) and fn_name == "open" and self._is_path_expr(node.func.value)
        )
        if fn_name in _SANDBOX_FORBIDDEN or _is_open_write(node, path_open=is_path_open):
            self.rejected = True
            return "none"

        decided = self._check_print_call(node, allow_top_print, fn_name)
        if decided is not None:
            return decided

        decided = self._check_setup_call(node, fn_name)
        if decided is not None:
            return decided

        decided = self._check_export_call(node, fn_name)
        if decided is not None:
            return decided

        if isinstance(node.func, ast.Name) and fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)
        if isinstance(node.func, ast.Name) and fn_name in self.lambda_fns:
            lam = self.lambda_fns[fn_name]
            return self._eval_lambda_call(lam, node)
        decided = self._check_forbidden_call(node, fn_name)
        if decided is not None:
            return decided

        decided = self._check_loader_call(node, fn_name)
        if decided is not None:
            return decided

        if isinstance(node.func, ast.Attribute):
            obj_t = self.eval_expr(node.func.value)
            root_var = _root_name(node.func.value)
            if fn_name == "format":
                return self._eval_format_call(node)
            if fn_name == "join" and obj_t not in _USABLE_TAINT:
                return self._eval_join_call(node)
            if (
                fn_name in ("append", "appendleft", "extend", "extendleft", "insert", "update", "setdefault")
                and root_var is not None
            ):
                return self._eval_container_change(node, fn_name, obj_t, root_var)
            if fn_name in ("fill", "put", "isetitem") and root_var is not None:
                val_args = [*node.args, *(kw.value for kw in node.keywords)]
                if not val_args or any(self.eval_expr(a) not in _USABLE_TAINT for a in val_args):
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "cell" and root_var is not None:
                val_kw = next(
                    (kw.value for kw in node.keywords if kw.arg == "value"),
                    node.args[2] if len(node.args) >= 3 else None,
                )
                if val_kw is not None and self.eval_expr(val_kw) not in _USABLE_TAINT:
                    self._untaint_with_aliases(root_var)
                    return "none"
            decided = self._check_database_call(node, fn_name, obj_t)
            if decided is not None:
                return decided
            if obj_t in _USABLE_TAINT:
                decided = self._eval_simple_method(node, allow_top_print, fn_name, root_var)
                if decided is not None:
                    return decided
                inplace_kw = next((kw.value for kw in node.keywords if kw.arg == "inplace"), None)
                is_inplace = inplace_kw is not None and not (
                    isinstance(inplace_kw, ast.Constant) and inplace_kw.value is False
                )
                if is_inplace and fn_name in _SANDBOX_SAFE_INPLACE_METHODS:
                    self._last_call_is_void = True
                    return "data"
                if fn_name in _SANDBOX_MUTATING_METHODS or is_inplace:
                    return self._eval_in_place_method(node, fn_name, root_var, is_inplace)
                if fn_name in _SANDBOX_SAFE_READ_METHODS:
                    is_selector = fn_name in _SANDBOX_COL_SELECTOR_METHODS
                    decided = self._check_keyword_arguments(node, fn_name, root_var)
                    if decided is not None:
                        return decided
                    for a in node.args:
                        if isinstance(a, ast.Lambda) or (
                            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                        ):
                            cb_t = self._inspect_callback(a, receiver_root=root_var)
                            if fn_name in ("groupby", "group_by") and (
                                cb_t in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(a)
                            ):
                                continue
                            return "none"
                        if fn_name in ("rename", "to_string", "to_markdown", "pivot_table"):
                            if self._ast_has_forged_literal(a, allow_ident_str=True):
                                return "none"
                            continue
                        if fn_name == "cell" and self._is_index_expr(a):
                            continue
                        if fn_name == "astype":
                            if isinstance(a, ast.Name) and a.id in ("int", "float", "str", "bool"):
                                continue
                            if (
                                isinstance(a, ast.Attribute)
                                and isinstance(a.value, ast.Name)
                                and a.value.id in self.imported
                                and a.attr
                                in (
                                    "int8",
                                    "int16",
                                    "int32",
                                    "int64",
                                    "uint8",
                                    "uint16",
                                    "uint32",
                                    "uint64",
                                    "float16",
                                    "float32",
                                    "float64",
                                    "str_",
                                    "bool_",
                                )
                            ):
                                continue
                        at = self.eval_expr(a)
                        if at in _USABLE_TAINT:
                            continue
                        if at == "expr" and fn_name in (
                            "select",
                            "filter",
                            "with_columns",
                            "group_by",
                            "sort",
                            "agg",
                        ):
                            continue
                        if (
                            isinstance(a, (ast.List, ast.Tuple))
                            and fn_name in ("select", "filter", "with_columns", "group_by", "sort", "agg")
                            and all(
                                self.eval_expr(e) in ("expr", *_USABLE_TAINT)
                                or (
                                    isinstance(e, ast.Constant)
                                    and isinstance(e.value, str)
                                    and not _str_is_forged_label(e.value)
                                )
                                for e in a.elts
                            )
                        ):
                            continue
                        if isinstance(a, ast.Constant) and (a.value is None or isinstance(a.value, bool)):
                            continue
                        if (
                            isinstance(a, ast.Constant)
                            and isinstance(a.value, str)
                            and not (
                                _str_is_forged_label(a.value)
                                if is_selector
                                else _str_has_suspicious_digits(a.value)
                            )
                        ):
                            continue
                        if isinstance(a, (ast.List, ast.Tuple)) and all(
                            isinstance(e, ast.Constant)
                            and isinstance(e.value, str)
                            and not (
                                _str_is_forged_label(e.value)
                                if is_selector
                                else _str_has_suspicious_digits(e.value)
                            )
                            for e in a.elts
                        ):
                            continue
                        num = _num_literal(a)
                        if num is None and isinstance(a, ast.Name) and a.id in self.small_int_vars:
                            num = Decimal(self.small_int_vars[a.id])
                        if num is not None:
                            if fn_name == "quantile" and Decimal(0) <= num <= Decimal(1):
                                continue
                            if (
                                fn_name
                                in (
                                    "head",
                                    "tail",
                                    "round",
                                    "nlargest",
                                    "nsmallest",
                                    "most_common",
                                    "diff",
                                    "rolling",
                                    "first",
                                    "last",
                                    "fetchmany",
                                    "read",
                                    "cell",
                                    "split",
                                    "rsplit",
                                )
                                and num == int(num)
                                and -10 <= int(num) <= 1_000_000
                            ):
                                continue
                            if num == 0:
                                continue
                        return "none"
                    return "data"
                self.has_exported_file = True
                if root_var is not None:
                    self._untaint_with_aliases(root_var)
                return "none"
            return self._eval_untainted_method(node, fn_name, root_var)

        if fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)

        return self._eval_func_args(fn_name, node)
