from __future__ import annotations

import ast

from session_svc.claims.code_check.python_rules.loaders import _SANDBOX_STRINGIO
from session_svc.claims.code_check.python_rules.plotting import _SANDBOX_PLOT_MODULES
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS
from session_svc.claims.code_check.syntax import _num_literal, _root_name


class ExpressionKinds:
    def _is_plot_expr(self, node: ast.AST) -> bool:
        """M-5 + L-3: True for matplotlib/seaborn figure/axes handles (including `axes[0]`, `axes[0, 1]`,
        `plt.figure()`, `plt.subplots()`, `fig.add_subplot()`)."""
        if isinstance(node, ast.Name):
            return node.id in self.plot_objs
        if isinstance(node, ast.Subscript):
            return self._is_plot_expr(node.value)
        if isinstance(node, ast.Attribute) and _root_name(node.value) in self.plot_objs:
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                mod = self.imported_modules.get(node.func.value.id, "")
                if mod in _SANDBOX_PLOT_MODULES or node.func.value.id in self.plot_objs:
                    return True
            elif self._is_plot_expr(node.func.value):
                return True
        return False

    def _is_path_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.path_vars
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in self.trusted_path_cls:
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.trusted_path_mods
                and node.func.attr in ("Path", "PosixPath", "PurePath")
            ):
                return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_expr(node.left)
        return False

    def _canon_key(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            cur = node.id
            seen: set[str] = set()
            while cur in self.aliases and cur not in seen:
                seen.add(cur)
                cur = self.aliases[cur]
            return f"Name({cur})"
        return ast.dump(node)

    def _is_stringio_cls_ref(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in _SANDBOX_STRINGIO or node.id in self.stringio_cls
        if isinstance(node, ast.Attribute):
            return node.attr in _SANDBOX_STRINGIO
        return False

    def _is_stringio_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.stringio_vars
        if isinstance(node, ast.Call):
            fn = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            return fn in _SANDBOX_STRINGIO or (isinstance(node.func, ast.Name) and fn in self.stringio_cls)
        return False

    def _collect_all_roots(self, node: ast.AST) -> set[str]:
        """M-1: Recursively gather ALL variable roots referenced anywhere inside an expression (`[[df]]`,
        `[x for x in [df]]`, `dict(a=rows[0])`, `np.asarray(df)`, `helper(df)`), expanded through `container_owners`."""
        found: set[str] = set()
        for sub_n in ast.walk(node):
            if isinstance(sub_n, ast.Name) and isinstance(sub_n.ctx, ast.Load):
                nm = sub_n.id
                if (
                    nm not in self.imported
                    and nm not in _PY_BUILTINS
                    and nm not in self.helper_fns
                    and nm not in self.lambda_fns
                ):
                    found.add(nm)
        expanded = set(found)
        for r in found:
            expanded |= self.container_owners.get(r, set())
            if r in self.aliases:
                expanded.add(self.aliases[r])
        return expanded

    def _is_index_expr(self, node: ast.AST) -> bool:
        """True for a ``range(...)`` / ``enumerate(...)`` loop index variable or simple integer offset (``i + 1``)."""
        if isinstance(node, ast.Name):
            return node.id in self.index_vars
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            ln, rn = _num_literal(node.left), _num_literal(node.right)
            if (
                self._is_index_expr(node.left)
                and rn is not None
                and rn == int(rn)
                and -1000 <= int(rn) <= 1000
            ):
                return True
            if (
                isinstance(node.op, ast.Add)
                and self._is_index_expr(node.right)
                and ln is not None
                and ln == int(ln)
                and -1000 <= int(ln) <= 1000
            ):
                return True
        return False

    def _is_str_expr(self, node: ast.AST) -> bool:
        """M-2: True when an expression produces a formatted/stringified value (blocks `str(a) + str(b)` stitching)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return True
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.Name) and node.id in self.str_vars:
            return True
        if isinstance(node, ast.BinOp):
            if (
                isinstance(node.op, ast.Mod)
                and isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
            ):
                return True
            if isinstance(node.op, ast.Add) and (
                self._is_str_expr(node.left) or self._is_str_expr(node.right)
            ):
                return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("str", "repr", "format", "chr", "ascii"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                "format",
                "join",
                "to_string",
                "to_markdown",
                "strip",
                "lstrip",
                "rstrip",
                "lower",
                "upper",
                "title",
            ):
                return True
        return False
