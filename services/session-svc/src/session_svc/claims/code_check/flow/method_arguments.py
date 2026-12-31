from __future__ import annotations

import ast
import re

from session_svc.claims.code_check.python_rules.keyword_arguments import _SANDBOX_SAFE_KWARGS
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _SAFE_FSTR_SPEC_RE,
    _is_pure_non_numeric_bucket_cb,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import _num_literal


class MethodArguments:
    def _check_fill_arguments(self, node: ast.Call, fn_name, val_args, root_var, res_t: _Taint) -> _Taint:
        if fn_name in ("reindex", "shift"):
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
                    isinstance(a, ast.Name) and (a.id in self.lambda_fns or a.id in self.helper_fns)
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
        return res_t

    def _check_keyword_arguments(self, node: ast.Call, fn_name, root_var):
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
                        isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bool, type(None)))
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
