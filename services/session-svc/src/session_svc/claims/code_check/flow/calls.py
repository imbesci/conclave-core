from __future__ import annotations

import ast
import re
from decimal import Decimal

from session_svc.claims.code_check.export_paths import (
    _SANDBOX_EXPORT_METHODS,
    _SANDBOX_SAFE_INPLACE_METHODS,
    _SANDBOX_STR_OR_EXPORT_METHODS,
    _SQL_UNIT_ALIAS_RE,
)
from session_svc.claims.code_check.flow.export_targets import _is_safe_export_target, _is_safe_file_path_arg
from session_svc.claims.code_check.flow.sql_checks import _is_safe_sql_literal
from session_svc.claims.code_check.python_methods import (
    _SANDBOX_INPLACE_ARG0_FUNCS,
    _SANDBOX_SAFE_READ_METHODS,
)
from session_svc.claims.code_check.python_rules.forbidden import _SANDBOX_FORBIDDEN
from session_svc.claims.code_check.python_rules.keyword_arguments import _SANDBOX_SAFE_KWARGS
from session_svc.claims.code_check.python_rules.loaders import _TRUSTED_LOADER_MODULES
from session_svc.claims.code_check.python_rules.methods import (
    _SANDBOX_FILTER_PREDICATE_METHODS,
    _SANDBOX_MUTATING_METHODS,
    _SANDBOX_SAFE_UNT_METHODS,
)
from session_svc.claims.code_check.python_rules.pandas_options import _SAFE_PANDAS_OPTION_KEYS
from session_svc.claims.code_check.python_rules.plotting import (
    _SANDBOX_PLOT_MODULES,
    _SANDBOX_SAFE_PLOT_CALLS,
    _SANDBOX_VOID_PLOT_CALLS,
)
from session_svc.claims.code_check.python_rules.safe_calls import (
    _SANDBOX_SAFE_BUILTINS,
    _SANDBOX_SAFE_CALL_MODULES,
    _SANDBOX_SAFE_OS_FUNCS,
    _SANDBOX_SAFE_OS_PATH_FUNCS,
    _SANDBOX_SAFE_WARNINGS_FUNCS,
)
from session_svc.claims.code_check.python_rules.scales import _SANDBOX_SCALES
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _FMT_SPEC_BRACE_RE,
    _SAFE_FSTR_SPEC_RE,
    _SANDBOX_COL_SELECTOR_METHODS,
    _fmt_str_has_bad_digits,
    _is_pure_non_numeric_bucket_cb,
    _str_has_suspicious_digits,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import (
    _SAFE_ADJ_UNIT_FIELDS,
    _is_open_write,
    _num_literal,
    _root_name,
)


class Calls:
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

        if isinstance(node.func, ast.Name) and fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)
        if isinstance(node.func, ast.Name) and fn_name in self.lambda_fns:
            lam = self.lambda_fns[fn_name]
            return self._eval_lambda_call(lam, node)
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

        if isinstance(node.func, ast.Attribute):
            obj_t = self.eval_expr(node.func.value)
            root_var = _root_name(node.func.value)
            if fn_name == "format":
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
                    return "none"
                fmt_str = node.func.value.value
                if len(fmt_str) > 8_192:
                    return "none"
                masked = fmt_str.replace("{{", "\x00").replace("}}", "\x01")
                if "{" not in masked:
                    return "none"
                fields = list(_FMT_SPEC_BRACE_RE.finditer(masked))
                if not fields:
                    return "none"
                cur_f = 0
                for idx_f, mf in enumerate(fields):
                    seg = masked[cur_f : mf.start()].replace("\x00", "{").replace("\x01", "}")
                    if "{" in seg or "}" in seg:
                        return "none"
                    if idx_f > 0 and seg in ("", ".", ","):
                        return "none"
                    if _fmt_str_has_bad_digits(seg, adj_left=idx_f > 0, adj_right=True):
                        return "none"
                    inner = mf.group(0)[1:-1]
                    if ":" in inner:
                        spec_s = inner.split(":", 1)[1]
                        if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                            return "none"
                    cur_f = mf.end()
                tail_f = masked[cur_f:].replace("\x00", "{").replace("\x01", "}")
                if (
                    "{" in tail_f
                    or "}" in tail_f
                    or _fmt_str_has_bad_digits(tail_f, adj_left=True, adj_right=False)
                ):
                    return "none"
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if fn_name == "join" and obj_t not in _USABLE_TAINT:
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
                    return "none"
                sep_s = node.func.value.value
                if sep_s == "" or "." in sep_s or re.search(r"\d", sep_s):
                    return "none"
                if sep_s == "," and any(
                    isinstance(sub_n, (ast.JoinedStr, ast.List, ast.Tuple))
                    and any(
                        self._is_str_expr(e)
                        for e in (sub_n.elts if isinstance(sub_n, (ast.List, ast.Tuple)) else [sub_n])
                    )
                    for a in node.args
                    for sub_n in ast.walk(a)
                ):
                    return "none"
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if (
                fn_name in ("append", "appendleft", "extend", "extendleft", "insert", "update", "setdefault")
                and root_var is not None
            ):
                if (
                    fn_name == "insert"
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)
                    and node.args[1].value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
                ):
                    self.mutated_unit_fields.add(node.args[1].value.strip().casefold())
                if fn_name in ("update", "setdefault"):
                    for a_u in node.args:
                        self._record_dict_unit_keys(a_u)
                    for kw_u in node.keywords:
                        if kw_u.arg and kw_u.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(kw_u.arg.strip().casefold())
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if (
                    vals
                    and all(v in _USABLE_TAINT for v in vals)
                    and (root_var in self.empty_containers or obj_t in _USABLE_TAINT)
                ):
                    self.taint[root_var] = "data"
                    self.empty_containers.discard(root_var)
                    for a_node in (*node.args, *(kw.value for kw in node.keywords)):
                        self.container_owners.setdefault(root_var, set()).update(
                            self._collect_all_roots(a_node)
                        )
                else:
                    self._untaint_with_aliases(root_var)
                if fn_name != "setdefault":
                    self._last_call_is_void = True
                return self.taint.get(root_var, "none") if fn_name == "setdefault" else "none"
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
                        if isinstance(a, ast.Constant) and (
                            a.value is None or isinstance(a.value, (bool, str))
                        ):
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
            if obj_t in _USABLE_TAINT:
                if fn_name == "reverse" or (
                    fn_name == "sort"
                    and not node.args
                    and not any(
                        kw.arg in ("by", "descending", "nulls_last", "maintain_order") for kw in node.keywords
                    )
                ):
                    if fn_name == "sort":
                        key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                        if key_kw is not None and not self._validate_sort_key_cb(
                            key_kw, receiver_root=root_var
                        ):
                            self.rejected = True
                            return "none"
                    self._last_call_is_void = True
                    return "none"
                if fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
                    for a in (*node.args, *(kw.value for kw in node.keywords)):
                        if isinstance(a, ast.Lambda) or (
                            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                        ):
                            self._inspect_callback(a, receiver_root=root_var)
                            return "none"
                        self.eval_expr(a)
                    return "data"
                if fn_name == "info":
                    buf_kw = next(
                        (kw.value for kw in node.keywords if kw.arg == "buf"),
                        node.args[1] if len(node.args) >= 2 else None,
                    )
                    if buf_kw is not None and not (isinstance(buf_kw, ast.Constant) and buf_kw.value is None):
                        self.rejected = True
                        return "none"
                    if not allow_top_print:
                        self.rejected = True
                        return "none"
                    self.has_tainted_output = True
                    self._last_call_is_void = True
                    return "none"
                if fn_name in ("commit", "rollback", "close", "seek"):
                    if fn_name in ("commit", "rollback") and (node.args or node.keywords):
                        self.rejected = True
                        return "none"
                    self._last_call_is_void = True
                    return "none"
                if fn_name in (
                    "assign",
                    "agg",
                    "aggregate",
                    "rename",
                    "to_frame",
                    "reset_index",
                    "set_axis",
                    "add_prefix",
                    "add_suffix",
                ):
                    for a_u in node.args:
                        self._record_unit_fields_in_ast(a_u)
                    for kw_a in node.keywords:
                        if kw_a.arg and kw_a.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(kw_a.arg.strip().casefold())
                        self._record_unit_fields_in_ast(kw_a.value)
                if fn_name in ("get", "pop"):
                    default_node = (
                        node.args[1]
                        if len(node.args) >= 2
                        else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                    )
                    if default_node is not None:
                        if isinstance(default_node, ast.Constant) and default_node.value is None:
                            return "data"
                        if _num_literal(default_node) == 0:
                            return "data"
                        return "data" if self.eval_expr(default_node) in _USABLE_TAINT else "none"
                    return "data"
                inplace_kw = next((kw.value for kw in node.keywords if kw.arg == "inplace"), None)
                is_inplace = inplace_kw is not None and not (
                    isinstance(inplace_kw, ast.Constant) and inplace_kw.value is False
                )
                if is_inplace and fn_name in _SANDBOX_SAFE_INPLACE_METHODS:
                    self._last_call_is_void = True
                    return "data"
                if fn_name in _SANDBOX_MUTATING_METHODS or is_inplace:
                    val_args = [*node.args, *(kw.value for kw in node.keywords if kw.arg != "inplace")]
                    res_t: _Taint = "none"
                    if fn_name == "fillna" and len(val_args) == 1 and _num_literal(val_args[0]) == 0:
                        res_t = "data"
                    elif fn_name in ("mul", "multiply", "div", "divide", "truediv") and len(val_args) == 1:
                        num = _num_literal(val_args[0])
                        if (num is not None and abs(num) in _SANDBOX_SCALES) or self.eval_expr(
                            val_args[0]
                        ) in _USABLE_TAINT:
                            res_t = "data"
                    elif fn_name == "add" and root_var is not None and len(val_args) == 1:
                        if self.eval_expr(val_args[0]) in _USABLE_TAINT:
                            res_t = "data"
                        else:
                            self._untaint_with_aliases(root_var)
                            res_t = "none"
                    elif fn_name in ("merge", "join"):
                        ok_m = True
                        for a in node.args:
                            if self.eval_expr(a) not in _USABLE_TAINT and not (
                                isinstance(a, ast.Constant) and isinstance(a.value, (str, bool, type(None)))
                            ):
                                ok_m = False
                        for kw in node.keywords:
                            if kw.arg in _SANDBOX_SAFE_KWARGS:
                                continue
                            if self.eval_expr(kw.value) not in _USABLE_TAINT and not (
                                isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, (str, bool, type(None)))
                            ):
                                ok_m = False
                        res_t = "data" if ok_m else "none"
                    elif fn_name in ("reindex", "shift"):
                        fv = next((kw.value for kw in node.keywords if kw.arg == "fill_value"), None)
                        if (
                            fv is None
                            or self.eval_expr(fv) in _USABLE_TAINT
                            or _num_literal(fv) == 0
                            or (isinstance(fv, ast.Constant) and fv.value is None)
                        ):
                            res_t = "data"
                    elif (
                        fn_name
                        in (
                            "agg",
                            "aggregate",
                            "apply",
                            "applymap",
                            "map",
                            "map_elements",
                            "transform",
                            "pipe",
                            "combine",
                            "combine_first",
                        )
                        and val_args
                    ):
                        is_agg_fn = fn_name in ("agg", "aggregate")
                        ok_all = True
                        for a in val_args:
                            if isinstance(a, ast.Lambda) or (
                                isinstance(a, ast.Name)
                                and (a.id in self.lambda_fns or a.id in self.helper_fns)
                            ):
                                if self._inspect_callback(a, receiver_root=root_var) not in _USABLE_TAINT:
                                    ok_all = False
                                    break
                            elif (
                                is_agg_fn
                                and (
                                    (
                                        isinstance(a, ast.Constant)
                                        and isinstance(a.value, str)
                                        and bool(re.fullmatch(r"[A-Za-z_]+", a.value))
                                    )
                                    or (
                                        isinstance(a, (ast.List, ast.Tuple))
                                        and all(
                                            isinstance(e, ast.Constant)
                                            and isinstance(e.value, str)
                                            and bool(re.fullmatch(r"[A-Za-z_]+", e.value))
                                            for e in a.elts
                                        )
                                    )
                                    or (
                                        isinstance(a, ast.Dict)
                                        and all(
                                            (
                                                isinstance(v, ast.Constant)
                                                and isinstance(v.value, str)
                                                and bool(re.fullmatch(r"[A-Za-z_]+", v.value))
                                            )
                                            or (
                                                isinstance(v, (ast.List, ast.Tuple))
                                                and all(
                                                    isinstance(e, ast.Constant)
                                                    and isinstance(e.value, str)
                                                    and bool(re.fullmatch(r"[A-Za-z_]+", e.value))
                                                    for e in v.elts
                                                )
                                            )
                                            for v in a.values
                                            if v is not None
                                        )
                                    )
                                    or (
                                        isinstance(a, ast.Tuple)
                                        and len(a.elts) == 2
                                        and all(
                                            isinstance(e, ast.Constant)
                                            and isinstance(e.value, str)
                                            and not _str_is_forged_label(e.value)
                                            for e in a.elts
                                        )
                                    )
                                )
                            ) or (
                                fn_name == "transform"
                                and isinstance(a, ast.Constant)
                                and isinstance(a.value, str)
                                and bool(re.fullmatch(r"[A-Za-z_]+", a.value))
                            ):
                                continue
                            elif self.eval_expr(a) not in ("expr", *_USABLE_TAINT):
                                ok_all = False
                                break
                        res_t = "data" if ok_all else "none"
                    elif val_args and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args):
                        res_t = "data"
                    if is_inplace and root_var is not None:
                        if res_t not in _USABLE_TAINT:
                            self._untaint_with_aliases(root_var)
                        else:
                            self.taint[root_var] = res_t
                    return res_t
                if fn_name in _SANDBOX_SAFE_READ_METHODS:
                    is_selector = fn_name in _SANDBOX_COL_SELECTOR_METHODS
                    for kw in node.keywords:
                        if kw.arg in ("initial", "fill_value", "default"):
                            if (
                                self.eval_expr(kw.value) not in _USABLE_TAINT
                                and _num_literal(kw.value) != 0
                                and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                            ):
                                return "none"
                            continue
                        if kw.arg == "float_format" and fn_name in ("to_string", "to_markdown"):
                            if not self._is_safe_float_format_expr(kw.value):
                                return "none"
                            continue
                        if kw.arg == "floatfmt" and fn_name == "to_markdown":
                            if (
                                isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, str)
                                and (not kw.value.value or _SAFE_FSTR_SPEC_RE.fullmatch(kw.value.value))
                            ):
                                continue
                            if isinstance(kw.value, (ast.List, ast.Tuple)) and all(
                                isinstance(e, ast.Constant)
                                and isinstance(e.value, str)
                                and (not e.value or _SAFE_FSTR_SPEC_RE.fullmatch(e.value))
                                for e in kw.value.elts
                            ):
                                continue
                            return "none"
                        if kw.arg in (
                            "header",
                            "columns",
                            "names",
                            "index",
                            "labels",
                            "mapper",
                            "by",
                            "suffixes",
                            "id_vars",
                            "value_vars",
                            "var_name",
                            "value_name",
                        ):
                            if self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                                return "none"
                            continue
                        if kw.arg in ("na_rep", "sep", "delimiter", "tablefmt"):
                            if self._ast_has_forged_literal(kw.value, allow_ident_str=False):
                                return "none"
                            continue
                        if kw.arg in (
                            "row",
                            "column",
                            "min_row",
                            "max_row",
                            "min_col",
                            "max_col",
                        ) and fn_name in ("cell", "iter_rows", "iter_cols"):
                            cn = _num_literal(kw.value)
                            if (
                                (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                                or (cn is not None and cn == int(cn) and 1 <= int(cn) <= 1_000_000)
                                or self._is_index_expr(kw.value)
                                or self.eval_expr(kw.value) in _USABLE_TAINT
                            ):
                                continue
                            return "none"
                        if isinstance(kw.value, ast.Lambda) or (
                            isinstance(kw.value, ast.Name)
                            and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                        ):
                            cb_t = self._inspect_callback(kw.value, receiver_root=root_var)
                            if (
                                fn_name in ("groupby", "group_by")
                                and kw.arg == "by"
                                and (cb_t in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(kw.value))
                            ):
                                continue
                            return "none"
                        if kw.arg not in _SANDBOX_SAFE_KWARGS:
                            kt = self.eval_expr(kw.value)
                            if (
                                kt not in _USABLE_TAINT
                                and not (
                                    isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, (bool, type(None)))
                                )
                                and not (
                                    isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, str)
                                    and not _str_is_forged_label(kw.value.value)
                                )
                            ):
                                num = _num_literal(kw.value)
                                if num != 0:
                                    return "none"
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
            if fn_name == "get" and root_var is not None and root_var in self.empty_containers:
                default_node = (
                    node.args[1]
                    if len(node.args) >= 2
                    else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                )
                if default_node is not None and _num_literal(default_node) == 0:
                    return "zero"
            if (
                fn_name == "col"
                and isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "polars"
                and node.args
                and all(
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and not _str_is_forged_label(a.value)
                    for a in node.args
                )
                and not node.keywords
            ):
                return "expr"
            if fn_name == "add" and root_var is not None and root_var not in self.imported:
                val_args = [*node.args, *(kw.value for kw in node.keywords)]
                if (
                    val_args
                    and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args)
                    and root_var in self.empty_containers
                ):
                    self.taint[root_var] = "data"
                    self.empty_containers.discard(root_var)
                else:
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "info":
                self.rejected = True
                return "none"
            if fn_name in ("close", "seek", "sort", "reverse", "clear"):
                if fn_name == "sort":
                    key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                    if key_kw is not None and not self._validate_sort_key_cb(key_kw, receiver_root=root_var):
                        self.rejected = True
                        return "none"
                self._last_call_is_void = True
                return "none"
            if root_var is not None and root_var in self.imported:
                return self._eval_func_args(fn_name, node)
            if (
                fn_name not in _SANDBOX_SAFE_UNT_METHODS
                and fn_name not in _SANDBOX_SAFE_READ_METHODS
                and fn_name not in _SANDBOX_MUTATING_METHODS
                and fn_name not in _SANDBOX_SAFE_INPLACE_METHODS
            ):
                self.rejected = True
            return "none"

        if fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)

        return self._eval_func_args(fn_name, node)
