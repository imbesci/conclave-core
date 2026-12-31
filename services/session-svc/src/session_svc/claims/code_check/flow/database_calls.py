from __future__ import annotations

import ast

from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT


class DatabaseCalls:
    def _is_safe_sqlite_conn_expr(self, node: ast.AST) -> bool:
        """H-1(a) + M-3 (fail-closed): True ONLY when `node` is provably a disk `sqlite3.connect(<file>)` connection,
        cursor, or `closing(sqlite3.connect(<file>))` — every other connection defaults to DuckDB-safe validation!"""
        if isinstance(node, ast.Name):
            return node.id in self.safe_sqlite_conns
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == "closing")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "closing")
                )
            ):
                return self._is_safe_sqlite_conn_expr(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor":
                return self._is_safe_sqlite_conn_expr(node.func.value)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "sqlite3"
            ):
                return not self._is_memory_connect(node)
            if isinstance(node.func, ast.Name) and self.imported_from_mod.get(node.func.id) == (
                "sqlite3",
                "connect",
            ):
                return not self._is_memory_connect(node)
        return False

    def _is_duckdb_connect_call(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "connect":
            return (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "duckdb"
            )
        if isinstance(node.func, ast.Name):
            return self.imported_from_mod.get(node.func.id) == ("duckdb", "connect")
        return False

    def _is_inmem_duckdb_expr(self, node: ast.AST) -> bool:
        """M-2b: True for `duckdb.connect()` / `duckdb.connect(':memory:')` (or its cursor/`closing(...)`), which may
        ONLY query quoted file paths (`read_csv_auto('a.csv')`) or currently tainted Python DataFrames!"""
        if isinstance(node, ast.Name):
            return node.id in self.inmem_duckdb_conns
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == "closing")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "closing")
                )
            ):
                return self._is_inmem_duckdb_expr(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor":
                return self._is_inmem_duckdb_expr(node.func.value)
            if self._is_duckdb_connect_call(node):
                return self._is_memory_connect(node)
        return False

    def _is_safe_sql_filter_params(self, node: ast.AST) -> bool:
        """M-2b: Allow clean parameter tuples/lists/dicts (e.g. `(2024,)`) ONLY when ALL `?`/`%s` placeholders sit
        outside `SELECT` projections (never in `SELECT ?`!)."""
        if isinstance(node, ast.Constant):
            return node.value is None or isinstance(node.value, (bool, str, int, float))
        if isinstance(node, (ast.Tuple, ast.List)):
            return all(self._is_safe_sql_filter_params(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(
                (k is None or self._is_safe_sql_filter_params(k))
                and (v is not None and self._is_safe_sql_filter_params(v))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        return self.eval_expr(node) in _USABLE_TAINT

    def _is_memory_connect(self, node: ast.Call) -> bool:
        if not node.args and not node.keywords:
            return True
        target = (
            node.args[0]
            if node.args
            else next((kw.value for kw in node.keywords if kw.arg == "database"), None)
        )
        if target is None:
            return True
        if self._is_path_expr(target):
            return False
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            low = target.value.strip().lower()
            return low == "" or low == ":memory:" or "mode=memory" in low
        return True
