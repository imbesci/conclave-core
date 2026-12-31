from __future__ import annotations

import ast
from decimal import Decimal

from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT
from session_svc.claims.code_check.strings import (
    _SANDBOX_COL_SELECTOR_METHODS,
    _is_pure_non_numeric_bucket_cb,
    _str_has_suspicious_digits,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import _num_literal

_LABEL_METHODS = frozenset({"rename", "to_string", "to_markdown", "pivot_table"})
_COLUMN_EXPRESSION_METHODS = frozenset({"select", "filter", "with_columns", "group_by", "sort", "agg"})
_COUNT_METHODS = frozenset(
    "head tail round nlargest nsmallest most_common diff rolling first last fetchmany read cell split"
    " rsplit".split()
)
_TYPE_NAMES = frozenset({"int", "float", "str", "bool"})
_NUMPY_TYPE_NAMES = frozenset(
    "int8 int16 int32 int64 uint8 uint16 uint32 uint64 float16 float32 float64 str_ bool_".split()
)


def _is_text(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


class ReadArguments:
    """Whether an argument of a method that only reads data could put an invented figure in its result."""

    def _read_argument_is_harmless(self, a: ast.expr, fn_name: str, root_var: str | None) -> bool:
        if isinstance(a, ast.Lambda) or (
            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
        ):
            result = self._inspect_callback(a, receiver_root=root_var)
            return fn_name in ("groupby", "group_by") and (
                result in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(a)
            )
        if fn_name in _LABEL_METHODS:
            return not self._ast_has_forged_literal(a, allow_ident_str=True)
        if fn_name == "cell" and self._is_index_expr(a):
            return True
        if fn_name == "astype" and self._is_type_name(a):
            return True
        taint = self.eval_expr(a)
        if taint in _USABLE_TAINT:
            return True
        if fn_name in _COLUMN_EXPRESSION_METHODS and (taint == "expr" or self._is_list_of_columns(a)):
            return True
        return (
            (isinstance(a, ast.Constant) and (a.value is None or isinstance(a.value, bool)))
            or _is_harmless_text(a, fn_name)
            or (isinstance(a, (ast.List, ast.Tuple)) and all(_is_harmless_text(e, fn_name) for e in a.elts))
            or self._is_harmless_number(a, fn_name)
        )

    def _is_type_name(self, a: ast.expr) -> bool:
        """``int``, or ``np.float64`` from an imported module."""
        if isinstance(a, ast.Name):
            return a.id in _TYPE_NAMES
        return (
            isinstance(a, ast.Attribute)
            and isinstance(a.value, ast.Name)
            and a.value.id in self.imported
            and a.attr in _NUMPY_TYPE_NAMES
        )

    def _is_list_of_columns(self, a: ast.expr) -> bool:
        return isinstance(a, (ast.List, ast.Tuple)) and all(
            self.eval_expr(e) in ("expr", *_USABLE_TAINT)
            or (_is_text(e) and not _str_is_forged_label(e.value))
            for e in a.elts
        )

    def _is_harmless_number(self, a: ast.expr, fn_name: str) -> bool:
        number = _num_literal(a)
        if number is None and isinstance(a, ast.Name) and a.id in self.small_int_vars:
            number = Decimal(self.small_int_vars[a.id])
        if number is None:
            return False
        is_count = fn_name in _COUNT_METHODS and number == int(number) and -10 <= int(number) <= 1_000_000
        return number == 0 or is_count or (fn_name == "quantile" and 0 <= number <= 1)


def _is_harmless_text(node: ast.AST, fn_name: str) -> bool:
    if not _is_text(node):
        return False
    if fn_name in _SANDBOX_COL_SELECTOR_METHODS:
        return not _str_is_forged_label(node.value)
    return not _str_has_suspicious_digits(node.value)
