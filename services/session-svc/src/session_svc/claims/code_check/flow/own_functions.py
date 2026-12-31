from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


class OwnFunctions:
    def _bind_call_params(
        self, sig: ast.arguments, call: ast.Call
    ) -> tuple[_SandboxFlow, bool, dict[str, set[str]]]:
        """Bind positional, keyword-only, default, *args, and **kwargs parameters onto a cloned frame."""
        pos_params = [a.arg for a in (*sig.posonlyargs, *sig.args)]
        kw_params = [a.arg for a in sig.kwonlyargs]
        all_named = set(pos_params) | set(kw_params)
        sub = self._clone()
        sub.call_depth = self.call_depth + 1
        for pname in all_named:
            sub._set_var(pname, "none")
        if sig.defaults:
            for pname, d_expr in zip(pos_params[-len(sig.defaults) :], sig.defaults, strict=True):
                sub._set_var(pname, self.eval_expr(d_expr), d_expr)
        for pname, d_expr in zip(kw_params, sig.kw_defaults, strict=True):
            if d_expr is not None:
                sub._set_var(pname, self.eval_expr(d_expr), d_expr)
        any_tainted = False
        param_arg_roots: dict[str, set[str]] = {}
        extra_pos_taints: list[_Taint] = []
        extra_pos_roots: set[str] = set()
        for idx, raw_arg in enumerate(call.args):
            arg = raw_arg.value if isinstance(raw_arg, ast.Starred) else raw_arg
            at = self.eval_expr(arg)
            if at in _USABLE_TAINT:
                any_tainted = True
            arg_roots = self._collect_all_roots(arg)
            if idx < len(pos_params) and not isinstance(raw_arg, ast.Starred):
                pname = pos_params[idx]
                sub._set_var(pname, at, arg)
                if arg_roots:
                    param_arg_roots.setdefault(pname, set()).update(arg_roots)
            else:
                extra_pos_taints.append(at)
                extra_pos_roots.update(arg_roots)
                if isinstance(raw_arg, ast.Starred):
                    for pname in pos_params[idx:]:
                        if arg_roots:
                            param_arg_roots.setdefault(pname, set()).update(arg_roots)
        extra_kw_taints: list[_Taint] = []
        extra_kw_roots: set[str] = set()
        for kw in call.keywords:
            at = self.eval_expr(kw.value)
            if at in _USABLE_TAINT:
                any_tainted = True
            arg_roots = self._collect_all_roots(kw.value)
            if kw.arg and kw.arg in all_named:
                sub._set_var(kw.arg, at, kw.value)
                if arg_roots:
                    param_arg_roots.setdefault(kw.arg, set()).update(arg_roots)
            else:
                extra_kw_taints.append(at)
                extra_kw_roots.update(arg_roots)
                if kw.arg is None:
                    for pname in all_named:
                        if arg_roots:
                            param_arg_roots.setdefault(pname, set()).update(arg_roots)
        if sig.vararg:
            vt: _Taint = (
                "data" if (extra_pos_taints and all(t in _USABLE_TAINT for t in extra_pos_taints)) else "none"
            )
            sub._set_var(sig.vararg.arg, vt)
            if extra_pos_roots:
                param_arg_roots.setdefault(sig.vararg.arg, set()).update(extra_pos_roots)
                sub.container_owners.setdefault(sig.vararg.arg, set()).update(extra_pos_roots)
        if sig.kwarg:
            kt: _Taint = (
                "data" if (extra_kw_taints and all(t in _USABLE_TAINT for t in extra_kw_taints)) else "none"
            )
            sub._set_var(sig.kwarg.arg, kt)
            if extra_kw_roots:
                param_arg_roots.setdefault(sig.kwarg.arg, set()).update(extra_kw_roots)
                sub.container_owners.setdefault(sig.kwarg.arg, set()).update(extra_kw_roots)
        return sub, any_tainted, param_arg_roots

    def _eval_lambda_call(self, lam: ast.Lambda, call: ast.Call) -> _Taint:
        if self.call_depth >= 8:
            self.rejected = True
            return "none"
        sub, any_tainted, param_arg_roots = self._bind_call_params(lam.args, call)
        param_names = {a.arg for a in (*lam.args.posonlyargs, *lam.args.args, *lam.args.kwonlyargs)}
        if lam.args.vararg:
            param_names.add(lam.args.vararg.arg)
        if lam.args.kwarg:
            param_names.add(lam.args.kwarg.arg)
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        res = sub.eval_expr(lam.body)
        if sub.rejected:
            self.rejected = True
            return "none"
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for pname, caller_roots in param_arg_roots.items():
            if pname in (sub.ever_untainted | sub.non_init_untainted) or sub.taint.get(pname) == "none":
                for caller_root in caller_roots:
                    self._untaint_with_aliases(caller_root)
        for bad_v in sub.ever_untainted | sub.non_init_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        return res if any_tainted else "none"

    def _eval_helper_call(
        self, fn_def: ast.FunctionDef, call: ast.Call, *, allow_top_print: bool = False
    ) -> _Taint:
        if self.call_depth >= 8:
            self.rejected = True
            return "none"
        sub, any_tainted, param_arg_roots = self._bind_call_params(fn_def.args, call)
        param_names = {a.arg for a in (*fn_def.args.posonlyargs, *fn_def.args.args, *fn_def.args.kwonlyargs)}
        if fn_def.args.vararg:
            param_names.add(fn_def.args.vararg.arg)
        if fn_def.args.kwarg:
            param_names.add(fn_def.args.kwarg.arg)
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        helper_returns: list[tuple[_Taint, bool]] = []
        for st in fn_def.body:
            sub._exec_stmt(
                st,
                is_last=False,
                in_helper=True,
                allow_helper_print=allow_top_print,
                in_branch=True,
                helper_returns=helper_returns,
            )
        if sub.rejected:
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        if allow_top_print and sub.has_tainted_output:
            self.has_tainted_output = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for pname, caller_roots in param_arg_roots.items():
            if pname in sub.non_init_untainted or sub.taint.get(pname) == "none":
                for caller_root in caller_roots:
                    self._untaint_with_aliases(caller_root)
        for bad_v in sub.non_init_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        non_none = [t for t, is_none in helper_returns if not is_none]
        self._last_helper_has_non_none_ret = bool(non_none)
        if not non_none:
            self._last_call_is_void = True
            return "none"
        if sub.rejected or not any_tainted:
            return "none"
        return non_none[0] if all(t in _USABLE_TAINT for t in non_none) else "none"
