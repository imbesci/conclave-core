from __future__ import annotations

import ast

from session_svc.claims.code_check.export_paths import _SANDBOX_SAFE_INPLACE_METHODS
from session_svc.claims.code_check.flow.method_arguments import MethodArguments
from session_svc.claims.code_check.flow.method_results import MethodResults
from session_svc.claims.code_check.flow.read_arguments import ReadArguments
from session_svc.claims.code_check.flow.value_calls import ValueCalls
from session_svc.claims.code_check.python_methods import _SANDBOX_SAFE_READ_METHODS
from session_svc.claims.code_check.python_rules.methods import _SANDBOX_MUTATING_METHODS
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.syntax import _root_name

_CONTAINER_CHANGES = frozenset(
    {"append", "appendleft", "extend", "extendleft", "insert", "update", "setdefault"}
)
_FILL_METHODS = frozenset({"fill", "put", "isetitem"})


def _is_in_place(node: ast.Call) -> bool:
    value = next((kw.value for kw in node.keywords if kw.arg == "inplace"), None)
    return value is not None and not (isinstance(value, ast.Constant) and value.value is False)


class MethodCalls(ValueCalls, MethodArguments, ReadArguments, MethodResults):
    """What comes out of ``something.method(...)``."""

    def _eval_method_call(self, node: ast.Call, fn_name: str, allow_top_print: bool) -> _Taint:
        receiver = self.eval_expr(node.func.value)
        root_var = _root_name(node.func.value)
        if fn_name == "format":
            return self._eval_format_call(node)
        if fn_name == "join" and receiver not in _USABLE_TAINT:
            return self._eval_join_call(node)
        if root_var is not None:
            if fn_name in _CONTAINER_CHANGES:
                return self._eval_container_change(node, fn_name, receiver, root_var)
            if fn_name in _FILL_METHODS:
                return self._eval_fill(node, root_var)
            if fn_name == "cell" and self._writes_invented_cell(node):
                self._untaint_with_aliases(root_var)
                return "none"
        decided = self._check_database_call(node, fn_name, receiver)
        if decided is not None:
            return decided
        if receiver in _USABLE_TAINT:
            return self._eval_data_method(node, fn_name, root_var, allow_top_print)
        return self._eval_untainted_method(node, fn_name, root_var)

    def _eval_fill(self, node: ast.Call, root_var: str) -> _Taint:
        values = [*node.args, *(kw.value for kw in node.keywords)]
        if not values or any(self.eval_expr(value) not in _USABLE_TAINT for value in values):
            self._untaint_with_aliases(root_var)
        return "none"

    def _writes_invented_cell(self, node: ast.Call) -> bool:
        third = node.args[2] if len(node.args) >= 3 else None
        value = next((kw.value for kw in node.keywords if kw.arg == "value"), third)
        return value is not None and self.eval_expr(value) not in _USABLE_TAINT

    def _eval_data_method(
        self, node: ast.Call, fn_name: str, root_var: str | None, allow_top_print: bool
    ) -> _Taint:
        """A method of something that comes from the data."""
        decided = self._eval_simple_method(node, allow_top_print, fn_name, root_var)
        if decided is not None:
            return decided
        is_in_place = _is_in_place(node)
        if is_in_place and fn_name in _SANDBOX_SAFE_INPLACE_METHODS:
            self._last_call_is_void = True
            return "data"
        if is_in_place or fn_name in _SANDBOX_MUTATING_METHODS:
            return self._eval_in_place_method(node, fn_name, root_var, is_in_place)
        if fn_name in _SANDBOX_SAFE_READ_METHODS:
            decided = self._check_keyword_arguments(node, fn_name, root_var)
            if decided is not None:
                return decided
            harmless = all(self._read_argument_is_harmless(a, fn_name, root_var) for a in node.args)
            return "data" if harmless else "none"
        self.has_exported_file = True
        if root_var is not None:
            self._untaint_with_aliases(root_var)
        return "none"
