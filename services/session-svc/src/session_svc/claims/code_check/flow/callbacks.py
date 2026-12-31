from __future__ import annotations

import ast

from session_svc.claims.code_check.python_methods import (
    _SANDBOX_INPLACE_ARG0_FUNCS,
    _SANDBOX_STRICT_MUTATOR_ATTRS,
)
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import _str_has_suspicious_digits, _str_is_forged_label


class Callbacks:
    @staticmethod
    def _ast_has_mutation(node: ast.AST) -> bool:
        """M-2a: True if a callback body performs any in-place mutation (`update`, `append`, `pop`, `clear`,
        `sort`, `reverse`, subscript/attr assignment, `del`, or walrus)."""
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Delete, ast.NamedExpr)):
                return True
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                tgts = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                if any(isinstance(t, (ast.Subscript, ast.Attribute)) for t in tgts):
                    return True
            if isinstance(sub, ast.Call):
                fn = (
                    sub.func.attr
                    if isinstance(sub.func, ast.Attribute)
                    else (sub.func.id if isinstance(sub.func, ast.Name) else "")
                )
                if (
                    fn in _SANDBOX_STRICT_MUTATOR_ATTRS
                    or fn in _SANDBOX_INPLACE_ARG0_FUNCS
                    or fn in ("pop", "clear", "sort", "reverse", "remove", "discard")
                ):
                    return True
        return False

    def _eval_lambda_on_tainted(
        self,
        lam: ast.Lambda,
        *,
        receiver_root: str | None = None,
        forbid_mutation: bool = False,
    ) -> _Taint:
        if self.call_depth >= 8 or not self._tick():
            self.rejected = True
            return "none"
        if forbid_mutation and self._ast_has_mutation(lam.body):
            self.rejected = True
            return "none"
        sub = self._clone()
        sub.call_depth = self.call_depth + 1
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        pos_params = [a.arg for a in (*lam.args.posonlyargs, *lam.args.args)]
        param_names: set[str] = set()
        for idx_p, a in enumerate([*lam.args.posonlyargs, *lam.args.args, *lam.args.kwonlyargs]):
            sub._set_var(a.arg, "data")
            param_names.add(a.arg)
            if idx_p == 0 and receiver_root is not None and a.arg in pos_params[:1]:
                sub.container_owners[a.arg] = set(
                    self.container_owners.get(receiver_root, {receiver_root})
                ) | {receiver_root}
        if lam.args.vararg:
            sub._set_var(lam.args.vararg.arg, "data")
            param_names.add(lam.args.vararg.arg)
        if lam.args.kwarg:
            sub._set_var(lam.args.kwarg.arg, "data")
            param_names.add(lam.args.kwarg.arg)
        res = sub.eval_expr(lam.body)
        if sub.rejected or (forbid_mutation and sub.ever_untainted):
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        if (
            receiver_root is not None
            and pos_params
            and (pos_params[0] in sub.ever_untainted or sub.taint.get(pos_params[0]) == "none")
        ):
            self._untaint_with_aliases(receiver_root)
        for bad_v in sub.ever_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        return res

    def _inspect_callback(
        self,
        cb_node: ast.AST,
        *,
        receiver_root: str | None = None,
        forbid_mutation: bool = False,
    ) -> _Taint:
        """Evaluate any callback (`lambda`, lambda var, or helper `def`) on tainted input and propagate mutations (M-1, M-2a, M5)."""
        if isinstance(cb_node, ast.Lambda):
            return self._eval_lambda_on_tainted(
                cb_node, receiver_root=receiver_root, forbid_mutation=forbid_mutation
            )
        if isinstance(cb_node, ast.Name) and cb_node.id in self.lambda_fns:
            return self._eval_lambda_on_tainted(
                self.lambda_fns[cb_node.id], receiver_root=receiver_root, forbid_mutation=forbid_mutation
            )
        if isinstance(cb_node, ast.Name) and cb_node.id in self.helper_fns:
            fn_def = self.helper_fns[cb_node.id]
            if self.call_depth >= 8 or not self._tick():
                self.rejected = True
                return "none"
            if forbid_mutation and any(self._ast_has_mutation(st) for st in fn_def.body):
                self.rejected = True
                return "none"
            sub = self._clone()
            sub.call_depth = self.call_depth + 1
            sub.ever_untainted = set()
            sub.non_init_untainted = set()
            pos_params = [a.arg for a in (*fn_def.args.posonlyargs, *fn_def.args.args)]
            param_names: set[str] = set()
            for idx_p, a in enumerate([*fn_def.args.posonlyargs, *fn_def.args.args, *fn_def.args.kwonlyargs]):
                sub._set_var(a.arg, "data")
                param_names.add(a.arg)
                if idx_p == 0 and receiver_root is not None and a.arg in pos_params[:1]:
                    sub.container_owners[a.arg] = set(
                        self.container_owners.get(receiver_root, {receiver_root})
                    ) | {receiver_root}
            if fn_def.args.vararg:
                sub._set_var(fn_def.args.vararg.arg, "data")
                param_names.add(fn_def.args.vararg.arg)
            if fn_def.args.kwarg:
                sub._set_var(fn_def.args.kwarg.arg, "data")
                param_names.add(fn_def.args.kwarg.arg)
            helper_returns: list[tuple[_Taint, bool]] = []
            for st in fn_def.body:
                sub._exec_stmt(
                    st, is_last=False, in_helper=True, in_branch=True, helper_returns=helper_returns
                )
            if sub.rejected or (forbid_mutation and (sub.non_init_untainted or sub.ever_untainted)):
                self.rejected = True
            if sub.has_exported_file:
                self.has_exported_file = True
            self.mutated_unit_fields |= sub.mutated_unit_fields
            if (
                receiver_root is not None
                and pos_params
                and (
                    pos_params[0] in (sub.non_init_untainted | sub.ever_untainted)
                    or sub.taint.get(pos_params[0]) == "none"
                )
            ):
                self._untaint_with_aliases(receiver_root)
            for bad_v in sub.non_init_untainted | sub.ever_untainted:
                if bad_v not in param_names:
                    self._untaint_with_aliases(bad_v)
            non_none = [t for t, is_none in helper_returns if not is_none]
            return non_none[0] if non_none and all(t in _USABLE_TAINT for t in non_none) else "none"
        return "none"

    def _ast_has_forged_literal(self, node: ast.AST, *, allow_ident_str: bool = False) -> bool:
        """True if an argument AST carries a callback, forged-digit string, or untainted non-zero numeric literal."""
        if isinstance(node, ast.Lambda):
            self._inspect_callback(node)
            return True
        if isinstance(node, ast.Name) and (node.id in self.helper_fns or node.id in self.lambda_fns):
            self._inspect_callback(node)
            return True
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return (
                    _str_is_forged_label(node.value)
                    if allow_ident_str
                    else _str_has_suspicious_digits(node.value)
                )
            if isinstance(node.value, bool) or node.value is None:
                return False
            if isinstance(node.value, (int, float)):
                return node.value != 0
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._ast_has_forged_literal(e, allow_ident_str=allow_ident_str) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(
                (k is not None and self._ast_has_forged_literal(k, allow_ident_str=allow_ident_str))
                or (v is not None and self._ast_has_forged_literal(v, allow_ident_str=allow_ident_str))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        return self.eval_expr(node) not in _USABLE_TAINT
