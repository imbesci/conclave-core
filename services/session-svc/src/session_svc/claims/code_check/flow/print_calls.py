from __future__ import annotations

import ast

from session_svc.claims.code_check.flow.export_targets import _is_safe_export_target
from session_svc.claims.code_check.python_rules.plotting import (
    _SANDBOX_PLOT_MODULES,
    _SANDBOX_SAFE_PLOT_CALLS,
    _SANDBOX_VOID_PLOT_CALLS,
)
from session_svc.claims.code_check.python_rules.safe_calls import _SANDBOX_SAFE_WARNINGS_FUNCS
from session_svc.claims.code_check.strings import _str_has_suspicious_digits


class PrintAndSetupCalls:
    def _check_print_call(self, node: ast.Call, allow_top_print: bool, fn_name):
        if (
            fn_name == "flush"
            and not node.args
            and not node.keywords
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr in ("stdout", "stderr")
            and isinstance(node.func.value.value, ast.Name)
            and self.imported_modules.get(node.func.value.value.id) == "sys"
        ):
            self._last_call_is_void = True
            return "none"

        is_print = isinstance(node.func, ast.Name) and node.func.id in ("print", "display")
        is_attr_print = isinstance(node.func, ast.Attribute) and node.func.attr in (
            "print",
            "pprint",
            "echo",
            "secho",
        )
        is_write = isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "display")
        if is_attr_print:
            self.rejected = True
            return "none"
        if is_print or is_write:
            if not allow_top_print:
                self.rejected = True
                return "none"
            self._validate_print_call(node)
            self._last_call_is_void = True
            return "none"

    def _check_setup_call(self, node: ast.Call, fn_name):
        is_warnings_cfg = (
            isinstance(node.func, ast.Name)
            and self.imported_from_mod.get(fn_name)
            in (("warnings", "filterwarnings"), ("warnings", "simplefilter"))
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "warnings"
            and fn_name in _SANDBOX_SAFE_WARNINGS_FUNCS
        )
        if is_warnings_cfg:
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
                if not isinstance(a, (ast.Constant, ast.Name, ast.Attribute)):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        is_os_mkdir = (
            isinstance(node.func, ast.Name)
            and self.imported_from_mod.get(fn_name) in (("os", "makedirs"), ("os", "mkdir"))
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "os"
            and fn_name in ("makedirs", "mkdir")
        )
        is_path_mkdir = (
            isinstance(node.func, ast.Attribute)
            and fn_name == "mkdir"
            and self._is_path_expr(node.func.value)
        )
        if is_os_mkdir or is_path_mkdir:
            if is_os_mkdir:
                p_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("name", "path")), None)
                )
                if p_arg is None or not _is_safe_export_target(p_arg, self):
                    self.rejected = True
                    return "none"
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        is_plot_call = isinstance(node.func, ast.Attribute) and (
            (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id, "") in _SANDBOX_PLOT_MODULES
            )
            or self._is_plot_expr(node.func.value)
        )
        if is_plot_call:
            if fn_name not in _SANDBOX_SAFE_PLOT_CALLS:
                self.rejected = True
                return "none"
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                self.eval_expr(a)
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
            if fn_name == "savefig":
                t_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "fname"), None)
                )
                if t_arg is None or not _is_safe_export_target(t_arg, self):
                    self.rejected = True
                    return "none"
                self.has_exported_file = True
            if fn_name in _SANDBOX_VOID_PLOT_CALLS:
                self._last_call_is_void = True
            else:
                self._last_call_is_nonfinal_ok = True
            return "none"
