from __future__ import annotations

import ast

from session_svc.claims.code_check.flow.export_calls import ExportCalls
from session_svc.claims.code_check.flow.loader_calls import LoaderAndDatabaseCalls
from session_svc.claims.code_check.flow.method_calls import MethodCalls
from session_svc.claims.code_check.flow.print_calls import PrintAndSetupCalls
from session_svc.claims.code_check.python_rules.forbidden import _SANDBOX_FORBIDDEN
from session_svc.claims.code_check.python_rules.taint import _Taint
from session_svc.claims.code_check.syntax import _is_open_write


class Calls(PrintAndSetupCalls, ExportCalls, LoaderAndDatabaseCalls, MethodCalls):
    def _eval_call(self, node: ast.Call, *, allow_top_print: bool = False) -> _Taint:
        """What a call gives back. Each check returns None when the call is not of its kind."""
        self._last_call_is_void = False
        self._last_call_is_nonfinal_ok = False
        self._last_helper_has_non_none_ret = False
        if not isinstance(node.func, (ast.Name, ast.Attribute)):
            self.rejected = True
            return "none"
        is_method = isinstance(node.func, ast.Attribute)
        fn_name = node.func.attr if is_method else node.func.id
        is_path_open = is_method and fn_name == "open" and self._is_path_expr(node.func.value)
        if fn_name in _SANDBOX_FORBIDDEN or _is_open_write(node, path_open=is_path_open):
            self.rejected = True
            return "none"

        decided = self._check_print_call(node, allow_top_print, fn_name)
        if decided is None:
            decided = self._check_setup_call(node, fn_name)
        if decided is None:
            decided = self._check_export_call(node, fn_name)
        if decided is None and not is_method:
            decided = self._check_own_function_call(node, fn_name, allow_top_print)
        if decided is None:
            decided = self._check_forbidden_call(node, fn_name)
        if decided is None:
            decided = self._check_loader_call(node, fn_name)
        if decided is not None:
            return decided
        if is_method:
            return self._eval_method_call(node, fn_name, allow_top_print)
        return self._eval_func_args(fn_name, node)

    def _check_own_function_call(self, node: ast.Call, fn_name: str, allow_top_print: bool) -> _Taint | None:
        """A function or a lambda that the code defines itself."""
        if fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)
        if fn_name in self.lambda_fns:
            return self._eval_lambda_call(self.lambda_fns[fn_name], node)
        return None
