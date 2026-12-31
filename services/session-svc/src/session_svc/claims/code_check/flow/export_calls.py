from __future__ import annotations

import ast

from session_svc.claims.code_check.export_paths import _SANDBOX_EXPORT_METHODS, _SANDBOX_STR_OR_EXPORT_METHODS
from session_svc.claims.code_check.flow.export_targets import _is_safe_export_target
from session_svc.claims.code_check.python_methods import _SANDBOX_INPLACE_ARG0_FUNCS
from session_svc.claims.code_check.python_rules.pandas_options import _SAFE_PANDAS_OPTION_KEYS
from session_svc.claims.code_check.python_rules.plotting import (
    _SANDBOX_PLOT_MODULES,
    _SANDBOX_SAFE_PLOT_CALLS,
)
from session_svc.claims.code_check.python_rules.safe_calls import (
    _SANDBOX_SAFE_BUILTINS,
    _SANDBOX_SAFE_CALL_MODULES,
    _SANDBOX_SAFE_OS_FUNCS,
    _SANDBOX_SAFE_OS_PATH_FUNCS,
    _SANDBOX_SAFE_WARNINGS_FUNCS,
)
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT
from session_svc.claims.code_check.syntax import _num_literal


class ExportCalls:
    def _check_export_call(self, node: ast.Call, fn_name):
        export_target = (
            node.args[0]
            if node.args
            else next(
                (
                    kw.value
                    for kw in node.keywords
                    if kw.arg in ("path_or_buf", "buf", "excel_writer", "path", "fname", "file", "fp")
                ),
                None,
            )
        )
        if fn_name in _SANDBOX_EXPORT_METHODS or (fn_name == "to_string" and export_target is not None):
            if fn_name in _SANDBOX_STR_OR_EXPORT_METHODS and export_target is None:
                pass
            elif fn_name == "to_sql":
                for kw in node.keywords:
                    if kw.arg == "buf":
                        self.rejected = True
                        return "none"
                self.has_exported_file = True
                self._last_call_is_void = True
                return "none"
            else:
                if export_target is None or not _is_safe_export_target(export_target, self):
                    self.rejected = True
                    return "none"
                self.has_exported_file = True
                self._last_call_is_void = True
                return "none"

        if fn_name in ("set_option", "option_context") or (
            isinstance(node.func, ast.Name) and fn_name in self.option_setter_fns
        ):
            if any(isinstance(a, ast.Starred) for a in node.args) or node.keywords:
                self.rejected = True
                return "none"
            if not node.args or len(node.args) % 2 != 0:
                self.rejected = True
                return "none"
            for k_node, v_node in zip(node.args[0::2], node.args[1::2], strict=True):
                if not (isinstance(k_node, ast.Constant) and isinstance(k_node.value, str)):
                    self.rejected = True
                    return "none"
                k_exact = k_node.value.strip().casefold()
                if k_exact not in _SAFE_PANDAS_OPTION_KEYS:
                    self.rejected = True
                    return "none"
                if k_exact == "display.float_format":
                    if not self._is_safe_float_format_expr(v_node):
                        self.rejected = True
                        return "none"
                elif not (
                    (
                        isinstance(v_node, ast.Constant)
                        and (v_node.value is None or isinstance(v_node.value, (int, bool)))
                    )
                    or _num_literal(v_node) is not None
                ):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        if (
            fn_name in _SANDBOX_INPLACE_ARG0_FUNCS
            and node.args
            and (
                isinstance(node.func, ast.Name)
                or (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and (node.func.value.id in self.imported or node.func.value.id in _PY_BUILTINS)
                )
            )
        ):
            target_roots = self._collect_all_roots(node.args[0])
            val_args = [*node.args[1:], *(kw.value for kw in node.keywords)]
            if target_roots and (
                not val_args or any(self.eval_expr(a) not in _USABLE_TAINT for a in val_args)
            ):
                for tr in target_roots:
                    self._untaint_with_aliases(tr)
            return "none"

    def _check_forbidden_call(self, node: ast.Call, fn_name):
        if isinstance(node.func, ast.Name):
            if fn_name in self.imported_from_mod:
                src_mod, orig_nm = self.imported_from_mod[fn_name]
                top_mod = src_mod.split(".")[0]
                is_allowed_from = (
                    src_mod in _SANDBOX_SAFE_CALL_MODULES
                    or top_mod in _SANDBOX_SAFE_CALL_MODULES
                    or (src_mod in _SANDBOX_PLOT_MODULES and orig_nm in _SANDBOX_SAFE_PLOT_CALLS)
                    or (src_mod == "os" and orig_nm in _SANDBOX_SAFE_OS_FUNCS)
                    or (src_mod == "os.path" and orig_nm in _SANDBOX_SAFE_OS_PATH_FUNCS)
                    or (src_mod == "warnings" and orig_nm in _SANDBOX_SAFE_WARNINGS_FUNCS)
                )
                if not is_allowed_from:
                    self.rejected = True
                    return "none"
            elif (
                fn_name not in self.trusted_loader_fns
                and fn_name not in self.option_setter_fns
                and fn_name not in self.trusted_path_cls
                and fn_name not in _SANDBOX_SAFE_BUILTINS
            ) or (
                fn_name in self.assigned
                and fn_name not in self.trusted_loader_fns
                and fn_name not in self.option_setter_fns
            ):
                self.rejected = True
                return "none"
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.imported_modules:
                full_mod = self.imported_modules[node.func.value.id]
                top_mod = full_mod.split(".")[0]
                is_allowed_mod_call = (
                    full_mod in _SANDBOX_SAFE_CALL_MODULES
                    or top_mod in _SANDBOX_SAFE_CALL_MODULES
                    or (full_mod == "os" and fn_name in _SANDBOX_SAFE_OS_FUNCS)
                    or (full_mod == "os.path" and fn_name in _SANDBOX_SAFE_OS_PATH_FUNCS)
                )
                if not is_allowed_mod_call:
                    self.rejected = True
                    return "none"
            elif (
                isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "path"
                and isinstance(node.func.value.value, ast.Name)
                and self.imported_modules.get(node.func.value.value.id) == "os"
            ):
                if fn_name not in _SANDBOX_SAFE_OS_PATH_FUNCS:
                    self.rejected = True
                    return "none"
                return "none"
            elif (
                isinstance(node.func.value, ast.Attribute)
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id in self.imported_modules
            ):
                full_mod = self.imported_modules[node.func.value.value.id]
                top_mod = full_mod.split(".")[0]
                if full_mod not in _SANDBOX_SAFE_CALL_MODULES and top_mod not in _SANDBOX_SAFE_CALL_MODULES:
                    self.rejected = True
                    return "none"
