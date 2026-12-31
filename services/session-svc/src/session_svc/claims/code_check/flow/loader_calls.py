from __future__ import annotations

import ast

from session_svc.claims.code_check.export_paths import _SQL_UNIT_ALIAS_RE
from session_svc.claims.code_check.flow.export_targets import _is_safe_file_path_arg
from session_svc.claims.code_check.flow.sql_checks import _is_safe_sql_literal
from session_svc.claims.code_check.python_methods import _SANDBOX_SAFE_READ_METHODS
from session_svc.claims.code_check.python_rules.loaders import _TRUSTED_LOADER_MODULES
from session_svc.claims.code_check.python_rules.methods import _SANDBOX_FILTER_PREDICATE_METHODS
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT
from session_svc.claims.code_check.strings import _str_is_forged_label
from session_svc.claims.code_check.syntax import _num_literal


class LoaderAndDatabaseCalls:
    def _check_loader_call(self, node: ast.Call, fn_name):
        all_call_args = [*node.args, *(kw.value for kw in node.keywords)]
        has_stringio_arg = any(self._is_stringio_expr(a) for a in all_call_args)

        def _loader_arg_blocked() -> bool:
            if self.has_exported_file or has_stringio_arg:
                return True
            if (
                fn_name == "connect"
                and self._is_memory_connect(node)
                and not self._is_duckdb_connect_call(node)
            ):
                return True
            for kw in node.keywords:
                if kw.arg in ("converters", "true_values", "false_values", "date_parser", "dialect"):
                    self._ast_has_forged_literal(kw.value)
                    return True
                if kw.arg == "header":
                    hn = _num_literal(kw.value)
                    if isinstance(kw.value, ast.Constant) and (
                        kw.value.value is None or isinstance(kw.value.value, bool)
                    ):
                        continue
                    if hn is not None and hn == int(hn) and 0 <= int(hn) <= 50:
                        continue
                    if isinstance(kw.value, (ast.List, ast.Tuple)) and all(
                        (en := _num_literal(e)) is not None and en == int(en) and 0 <= int(en) <= 20
                        for e in kw.value.elts
                    ):
                        continue
                    return True
                if kw.arg in ("names", "columns"):
                    self._record_unit_fields_in_ast(kw.value)
                    if self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                        return True
                if (
                    kw.arg == "params"
                    and fn_name not in ("read_sql", "read_sql_query")
                    and self._ast_has_forged_literal(kw.value)
                ):
                    return True
                if isinstance(kw.value, ast.Lambda) or (
                    isinstance(kw.value, ast.Name)
                    and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                ):
                    self._inspect_callback(kw.value)
                    return True
            for a in node.args[1:]:
                if isinstance(a, ast.Lambda) or (
                    isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                ):
                    self._inspect_callback(a)
                    return True
            if fn_name in ("read_json", "read_html"):
                src_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("path_or_buf", "io")), None)
                )
                if src_arg is None or not _is_safe_file_path_arg(src_arg, self):
                    return True
            if fn_name in ("read_sql", "read_sql_query", "read_sql_table"):
                q_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "sql"), None)
                )
                con_arg = (
                    node.args[1]
                    if len(node.args) >= 2
                    else next((kw.value for kw in node.keywords if kw.arg == "con"), None)
                )
                is_duck_con = con_arg is None or not self._is_safe_sqlite_conn_expr(con_arg)
                is_inmem_duck = con_arg is not None and self._is_inmem_duckdb_expr(con_arg)
                has_proj_ph = False
                if fn_name != "read_sql_table":
                    if q_arg is None:
                        return True
                    sql_ok, sql_txt, has_proj_ph = _is_safe_sql_literal(
                        q_arg, flow=self, is_duckdb=is_duck_con, is_mod_duckdb=is_inmem_duck
                    )
                    if not sql_ok:
                        return True
                    if _SQL_UNIT_ALIAS_RE.search(sql_txt):
                        self.mutated_unit_fields.add("*")
                if con_arg is None or self.eval_expr(con_arg) not in _USABLE_TAINT:
                    return True
                params_kw = next((kw.value for kw in node.keywords if kw.arg == "params"), None)
                if params_kw is not None:
                    if has_proj_ph and self._ast_has_forged_literal(params_kw):
                        return True
                    if not has_proj_ph and not self._is_safe_sql_filter_params(params_kw):
                        return True
                for extra_a in node.args[2:]:
                    if self._ast_has_forged_literal(extra_a):
                        return True
            return False

        if isinstance(node.func, ast.Name):
            if fn_name in self.trusted_loader_fns or (
                fn_name in ("open", "load") and fn_name not in self.assigned and fn_name not in self.imported
            ):
                return "none" if _loader_arg_blocked() else "data"
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.trusted_mod_aliases:
                mod = self.trusted_mod_aliases[node.func.value.id]
                if fn_name in _TRUSTED_LOADER_MODULES.get(mod, ()):
                    return "none" if _loader_arg_blocked() else "data"
            if fn_name in ("read_text", "read_bytes", "open") and self._is_path_expr(node.func.value):
                return "none" if self.has_exported_file else "data"

    def _check_database_call(self, node: ast.Call, fn_name, obj_t):
        is_sql_mod = isinstance(node.func.value, ast.Name) and self.imported_modules.get(
            node.func.value.id, ""
        ) in ("duckdb", "sqlite3")
        is_mod_duckdb = (
            isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id, "") == "duckdb"
        )
        is_inmem_duck = self._is_inmem_duckdb_expr(node.func.value)
        is_duck_con_call = (
            is_mod_duckdb or is_inmem_duck or not self._is_safe_sqlite_conn_expr(node.func.value)
        )
        if fn_name in ("execute", "executemany") or (
            fn_name in ("sql", "query")
            and (
                is_sql_mod
                or is_inmem_duck
                or (obj_t in _USABLE_TAINT and self._is_duckdb_connect_call(node.func.value))
                or (obj_t in _USABLE_TAINT and fn_name == "sql")
            )
        ):
            q_node = (
                node.args[0]
                if node.args
                else next((kw.value for kw in node.keywords if kw.arg in ("sql", "query")), None)
            )
            sql_ok, sql_txt, has_proj_ph = (
                _is_safe_sql_literal(
                    q_node,
                    flow=self,
                    is_duckdb=is_duck_con_call,
                    is_mod_duckdb=(is_mod_duckdb or is_inmem_duck),
                )
                if q_node is not None
                else (False, "", False)
            )
            if not sql_ok:
                self.has_exported_file = True
                self.rejected = True
                return "none"
            if _SQL_UNIT_ALIAS_RE.search(sql_txt):
                self.mutated_unit_fields.add("*")
            for extra_a in (
                *node.args[1:],
                *(kw.value for kw in node.keywords if kw.arg not in ("sql", "query")),
            ):
                if has_proj_ph:
                    if self._ast_has_forged_literal(extra_a):
                        return "none"
                elif not self._is_safe_sql_filter_params(extra_a):
                    return "none"
            if obj_t in _USABLE_TAINT or is_sql_mod:
                self._last_call_is_nonfinal_ok = True
                return "data" if not self.has_exported_file else "none"
            return "none"
        if obj_t == "expr":
            if fn_name in _SANDBOX_SAFE_READ_METHODS or fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
                is_pred = fn_name in _SANDBOX_FILTER_PREDICATE_METHODS or fn_name in (
                    "is_in",
                    "is_between",
                )
                for a in node.args:
                    at_e = self.eval_expr(a)
                    if at_e in ("expr", *_USABLE_TAINT):
                        continue
                    if (
                        is_pred
                        and isinstance(a, (ast.List, ast.Tuple, ast.Set))
                        and all(
                            isinstance(e, ast.Constant)
                            and (e.value is None or isinstance(e.value, (bool, str, int, float)))
                            for e in a.elts
                        )
                    ):
                        continue
                    if (
                        is_pred
                        and isinstance(a, ast.Constant)
                        and (a.value is None or isinstance(a.value, (bool, str, int, float)))
                    ):
                        continue
                    if isinstance(a, ast.Constant) and (a.value is None or isinstance(a.value, (bool, str))):
                        if isinstance(a.value, str) and _str_is_forged_label(a.value):
                            return "none"
                        continue
                    en = _num_literal(a)
                    if en is not None and (
                        en == 0 or (fn_name == "round" and en == int(en) and 0 <= int(en) <= 6)
                    ):
                        continue
                    return "none"
                return "expr"
            return "none"
