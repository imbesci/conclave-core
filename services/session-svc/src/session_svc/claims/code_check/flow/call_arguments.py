from __future__ import annotations

import ast
from decimal import Decimal

from session_svc.claims.code_check.python_rules.keyword_arguments import _SANDBOX_SAFE_KWARGS
from session_svc.claims.code_check.python_rules.safe_calls import _SANDBOX_SAFE_MAP_BUILTINS
from session_svc.claims.code_check.python_rules.scales import _SANDBOX_SCALES
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import (
    _SAFE_FSTR_SPEC_RE,
    _SANDBOX_SCALE_FUNCS,
    _fmt_str_has_bad_digits,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import (
    _SAFE_ADJ_UNIT_FIELDS,
    _is_plain_str_decoration,
    _num_literal,
    _root_name,
)


class CallArguments:
    def _validate_sort_key_cb(self, cb: ast.AST, *, receiver_root: str | None = None) -> bool:
        """M-4 + M-2a: Allow ONLY mutation-free lambdas, inspected helpers, or pure safe builtins as `key=` callbacks!"""
        if isinstance(cb, ast.Lambda) or (
            isinstance(cb, ast.Name) and (cb.id in self.helper_fns or cb.id in self.lambda_fns)
        ):
            self._inspect_callback(cb, receiver_root=receiver_root, forbid_mutation=True)
            return not self.rejected
        return bool(
            isinstance(cb, ast.Name) and cb.id in _SANDBOX_SAFE_MAP_BUILTINS and cb.id not in self.assigned
        )

    def _eval_value_function(self, fn_name: str, node: ast.Call, arg_taints, _finish) -> _Taint:
        if fn_name in ("average", "weighted_average"):
            kw_w = next((kw.value for kw in node.keywords if kw.arg == "weights"), None)
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if kw_w is not None and self.eval_expr(kw_w) not in _USABLE_TAINT:
                return _finish("none")
            return _finish("data")
        if fn_name == "next":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if (
                len(node.args) >= 2
                and arg_taints[1] not in _USABLE_TAINT
                and _num_literal(node.args[1]) != 0
                and not (isinstance(node.args[1], ast.Constant) and node.args[1].value is None)
            ):
                return _finish("none")
            return _finish("data")
        if arg_taints[0] not in _USABLE_TAINT:
            return _finish("none")
        for a, t in zip(node.args[1:], arg_taints[1:], strict=True):
            if t in _USABLE_TAINT:
                continue
            if isinstance(a, ast.Constant) and isinstance(a.value, (bool, type(None))):
                continue
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and not _str_is_forged_label(a.value):
                continue
            num = _num_literal(a)
            if num is not None and (
                num == 0 or (fn_name in _SANDBOX_SCALE_FUNCS and abs(num) in _SANDBOX_SCALES)
            ):
                continue
            return _finish("none")
        for kw in node.keywords:
            if kw.arg == "out":
                continue
            if kw.arg in (
                "name",
                "columns",
                "index",
                "names",
                "labels",
                "suffixes",
            ) and self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                return _finish("none")
            if kw.arg in ("na_rep", "sep", "delimiter", "tablefmt") and self._ast_has_forged_literal(
                kw.value, allow_ident_str=False
            ):
                return _finish("none")
            if kw.arg == "key" and fn_name in ("sorted", "min", "max", "nsmallest", "nlargest", "groupby"):
                if not self._validate_sort_key_cb(
                    kw.value, receiver_root=_root_name(node.args[0]) if node.args else None
                ):
                    self.rejected = True
                    return _finish("none")
                continue
            kt = self.eval_expr(kw.value)
            if kt in _USABLE_TAINT:
                continue
            if kw.arg in _SANDBOX_SAFE_KWARGS:
                if isinstance(kw.value, ast.Lambda) or (
                    isinstance(kw.value, ast.Name)
                    and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                ):
                    self._inspect_callback(kw.value)
                    return _finish("none")
                continue
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bool, type(None))):
                continue
            if (
                isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
                and not _str_is_forged_label(kw.value.value)
            ):
                continue
            return _finish("none")
        return _finish("data")

    def _eval_named_function_args(self, fn_name: str, node: ast.Call, arg_taints, _finish) -> _Taint:
        if fn_name == "groupby" and len(node.args) >= 1:
            key_arg = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            )
            if key_arg is not None and not self._validate_sort_key_cb(
                key_arg, receiver_root=_root_name(node.args[0])
            ):
                self.rejected = True
                return _finish("none")
            return _finish("data" if arg_taints[0] in _USABLE_TAINT else "none")
        if fn_name in ("min", "max"):
            first_root = _root_name(node.args[0]) if node.args else None
            for kw in node.keywords:
                if kw.arg == "key":
                    if not self._validate_sort_key_cb(kw.value, receiver_root=first_root):
                        self.rejected = True
                        return _finish("none")
                elif kw.arg == "default":
                    if (
                        self.eval_expr(kw.value) not in _USABLE_TAINT
                        and _num_literal(kw.value) != 0
                        and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    ):
                        return _finish("none")
                elif self.eval_expr(kw.value) not in _USABLE_TAINT:
                    return _finish("none")
            return _finish("data" if all(t in _USABLE_TAINT for t in arg_taints) else "none")
        return self._eval_value_function(fn_name, node, arg_taints, _finish)

    def _eval_collection_function(self, fn_name: str, node: ast.Call, arg_taints, _finish) -> _Taint:
        if fn_name == "enumerate":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            start_arg = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "start"), None)
            )
            if start_arg is not None:
                sn = _num_literal(start_arg)
                if sn is None or sn != int(sn) or not (0 <= int(sn) <= 10):
                    return _finish("none")
            return _finish("data")
        if fn_name == "round":
            return _finish(arg_taints[0] if arg_taints[0] in _USABLE_TAINT else "none")
        if fn_name == "format":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if len(node.args) >= 2:
                spec_a = node.args[1]
                if not (
                    isinstance(spec_a, ast.Constant)
                    and isinstance(spec_a.value, str)
                    and (not spec_a.value or _SAFE_FSTR_SPEC_RE.fullmatch(spec_a.value))
                ):
                    return _finish("none")
            return _finish("data")
        if fn_name == "sum":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if len(node.args) >= 2 and _num_literal(node.args[1]) != 0 and arg_taints[1] not in _USABLE_TAINT:
                return _finish("none")
            start_kw = next((kw.value for kw in node.keywords if kw.arg == "start"), None)
            if (
                start_kw is not None
                and _num_literal(start_kw) != 0
                and self.eval_expr(start_kw) not in _USABLE_TAINT
            ):
                return _finish("none")
            return _finish("data")
        if fn_name in ("nlargest", "nsmallest") and len(node.args) >= 2:
            kn = _num_literal(node.args[0])
            if kn is None and isinstance(node.args[0], ast.Name) and node.args[0].id in self.small_int_vars:
                kn = Decimal(self.small_int_vars[node.args[0].id])
            key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            if key_kw is not None and not self._validate_sort_key_cb(
                key_kw, receiver_root=_root_name(node.args[1])
            ):
                self.rejected = True
                return _finish("none")
            if (
                arg_taints[1] in _USABLE_TAINT
                and kn is not None
                and kn == int(kn)
                and 0 <= int(kn) <= 1_000_000
            ):
                return _finish("data")
            return _finish("none")
        return self._eval_named_function_args(fn_name, node, arg_taints, _finish)

    def _eval_func_args(self, fn_name: str, node: ast.Call) -> _Taint:
        out_kw = next((kw.value for kw in node.keywords if kw.arg == "out"), None)
        if fn_name == "dict":
            for kw_d in node.keywords:
                if kw_d.arg and kw_d.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(kw_d.arg.strip().casefold())
        if not node.args:
            if fn_name == "dict" and node.keywords:
                kvals = [self.eval_expr(kw.value) for kw in node.keywords]
                return "data" if all(v in _USABLE_TAINT for v in kvals) else "none"
            return "none"
        if fn_name in ("map", "filter") and len(node.args) >= 2:
            cb = node.args[0]
            iter_root = _root_name(node.args[1])
            if isinstance(cb, ast.Lambda) or (
                isinstance(cb, ast.Name) and (cb.id in self.helper_fns or cb.id in self.lambda_fns)
            ):
                cb_t = self._inspect_callback(cb, receiver_root=iter_root, forbid_mutation=True)
            elif (
                isinstance(cb, ast.Name)
                and cb.id in _SANDBOX_SAFE_MAP_BUILTINS
                and cb.id not in self.assigned
            ):
                cb_t = "data"
            else:
                self.rejected = True
                return "none"
            iter_taints = [self.eval_expr(a) for a in node.args[1:]]
            if fn_name == "filter":
                return "data" if all(t in _USABLE_TAINT for t in iter_taints) else "none"
            return (
                "data" if cb_t in _USABLE_TAINT and all(t in _USABLE_TAINT for t in iter_taints) else "none"
            )
        arg_taints = [self.eval_expr(a) for a in node.args]

        def _finish(res: _Taint) -> _Taint:
            if out_kw is not None and res not in _USABLE_TAINT:
                for rn in self._collect_all_roots(out_kw):
                    self._untaint_with_aliases(rn)
            return res

        return self._eval_collection_function(fn_name, node, arg_taints, _finish)

    def _check_output_arg(self, node: ast.AST) -> bool:
        """Validate one argument printed/written to output; sets ``has_tainted_output`` when tainted."""
        if _is_plain_str_decoration(node):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            l_plain = _is_plain_str_decoration(node.left)
            r_plain = _is_plain_str_decoration(node.right)
            if l_plain and r_plain:
                return True
            if l_plain:
                if (
                    isinstance(node.left, ast.Constant)
                    and isinstance(node.left.value, str)
                    and _fmt_str_has_bad_digits(node.left.value, adj_right=True)
                ):
                    return False
                return self._check_output_arg(node.right)
            if r_plain:
                if (
                    isinstance(node.right, ast.Constant)
                    and isinstance(node.right.value, str)
                    and _fmt_str_has_bad_digits(node.right.value, adj_left=True)
                ):
                    return False
                return self._check_output_arg(node.left)
        t = self.eval_expr(node)
        if t in _USABLE_TAINT:
            self.has_tainted_output = True
            return True
        return False
