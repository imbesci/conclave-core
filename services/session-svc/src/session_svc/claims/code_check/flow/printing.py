from __future__ import annotations

import ast
import re

from session_svc.claims.code_check.strings import _str_has_suspicious_digits


class Printing:
    def _output_literal_has_bad_digits(self, node: ast.AST) -> bool:
        """Inspect ONLY rendered output literal text (top-level strings, string BinOp(Add), and JoinedStr literal
        segments — NEVER format_spec like `:.1f` or subscript keys like `ws['C6']`)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _str_has_suspicious_digits(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if (
                isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
                and isinstance(node.right, ast.Constant)
                and isinstance(node.right.value, str)
                and (re.search(r"\d", node.left.value) or re.search(r"\d", node.right.value))
            ):
                return True
            return self._output_literal_has_bad_digits(node.left) or self._output_literal_has_bad_digits(
                node.right
            )
        if isinstance(node, ast.JoinedStr):
            return any(
                isinstance(v, ast.Constant)
                and isinstance(v.value, str)
                and _str_has_suspicious_digits(v.value)
                for v in node.values
            )
        return False

    def _validate_print_call(self, node: ast.Call) -> None:
        sep_stitch = False
        for kw in node.keywords:
            if kw.arg in ("sep", "end"):
                if not (isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)) or re.search(
                    r"\d", kw.value.value
                ):
                    self.rejected = True
                    return
                if kw.arg == "end" and (
                    not any(ch.isspace() for ch in kw.value.value) or "." in kw.value.value
                ):
                    self.rejected = True
                    return
                if kw.arg == "sep" and (kw.value.value in ("", ".", ",") or "." in kw.value.value):
                    sep_stitch = True
        for arg in node.args:
            if isinstance(arg, ast.Name) and arg.id in self.exc_vars:
                continue
            if not self._check_output_arg(arg):
                self.rejected = True
                return
            if self._output_literal_has_bad_digits(arg):
                self.rejected = True
                return
        if sep_stitch and len(node.args) >= 2:
            self.rejected = True
