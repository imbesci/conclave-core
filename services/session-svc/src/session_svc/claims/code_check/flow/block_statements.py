from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from session_svc.claims.code_check.flow.export_targets import _is_safe_export_target
from session_svc.claims.code_check.python_rules.loaders import _SANDBOX_LOADERS
from session_svc.claims.code_check.python_rules.safe_calls import _SANDBOX_SAFE_WITH_CALLS
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import _str_has_suspicious_digits

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


class BlockStatements:
    def _exec_with(
        self,
        stmt: ast.AST,
        in_helper: bool,
        allow_helper_print: bool,
        in_branch: bool,
        helper_returns: list[tuple[_Taint, bool]] | None,
        loop_exits: list[_SandboxFlow] | None,
    ) -> None:
        is_suppress = any(
            isinstance(item.context_expr, ast.Call)
            and (
                (isinstance(item.context_expr.func, ast.Name) and item.context_expr.func.id == "suppress")
                or (
                    isinstance(item.context_expr.func, ast.Attribute)
                    and item.context_expr.func.attr == "suppress"
                )
            )
            for item in stmt.items
        )
        target_flow = self._clone() if is_suppress else self
        if is_suppress:
            target_flow.non_init_untainted = set()
        for item in stmt.items:
            ce = item.context_expr
            is_safe_excel_writer = False
            if isinstance(ce, ast.Call):
                ce_fn = (
                    ce.func.id
                    if isinstance(ce.func, ast.Name)
                    else (ce.func.attr if isinstance(ce.func, ast.Attribute) else "")
                )
                is_allowed_cm = (
                    ce_fn in _SANDBOX_SAFE_WITH_CALLS
                    or (
                        isinstance(ce.func, ast.Name)
                        and (
                            ce_fn in target_flow.helper_fns
                            or ce_fn in target_flow.option_setter_fns
                            or ce_fn in target_flow.trusted_loader_fns
                        )
                    )
                    or (isinstance(ce.func, ast.Attribute) and ce_fn in _SANDBOX_LOADERS)
                )
                if not is_allowed_cm:
                    target_flow.rejected = True
                    break
                if ce_fn == "ExcelWriter":
                    ew_t = (
                        ce.args[0]
                        if ce.args
                        else next((kw.value for kw in ce.keywords if kw.arg == "path"), None)
                    )
                    if ew_t is None or not _is_safe_export_target(ew_t, target_flow):
                        target_flow.rejected = True
                        break
                    target_flow.has_exported_file = True
                    is_safe_excel_writer = True
            ct = target_flow.eval_expr(ce)
            if item.optional_vars is not None:
                target_flow._assign_target(item.optional_vars, ct, rhs=ce)
                if is_safe_excel_writer and isinstance(item.optional_vars, ast.Name):
                    target_flow.excel_writer_vars.add(item.optional_vars.id)
                ctx_roots = target_flow._collect_all_roots(item.context_expr)
                if ctx_roots:
                    for n in ast.walk(item.optional_vars):
                        if isinstance(n, ast.Name):
                            target_flow.container_owners.setdefault(n.id, set()).update(ctx_roots)
        for sub in stmt.body:
            target_flow._exec_stmt(
                sub,
                is_last=False,
                in_helper=in_helper,
                allow_helper_print=allow_helper_print,
                in_branch=in_branch or is_suppress,
                helper_returns=helper_returns,
                loop_exits=loop_exits,
            )
        if is_suppress:
            pre_sup = self._clone()
            for bad_v in target_flow.non_init_untainted:
                pre_sup._untaint_with_aliases(bad_v)
            self._merge_branches([pre_sup, target_flow])

    def _exec_for(
        self,
        stmt: ast.AST,
        in_helper: bool,
        allow_helper_print: bool,
        helper_returns: list[tuple[_Taint, bool]] | None,
    ) -> None:
        it = self.eval_expr(stmt.iter)
        iter_roots = self._collect_all_roots(stmt.iter)
        pre = self._clone()
        b_loop = self._clone()
        b_loop.ever_untainted = set()
        b_loop.non_init_untainted = set()
        b_loop._assign_target(stmt.target, "data" if it in _USABLE_TAINT else "none")
        if isinstance(stmt.iter, ast.Call) and isinstance(stmt.iter.func, ast.Name):
            if stmt.iter.func.id == "range" and isinstance(stmt.target, ast.Name):
                b_loop.index_vars.add(stmt.target.id)
            elif (
                stmt.iter.func.id == "enumerate"
                and isinstance(stmt.target, (ast.Tuple, ast.List))
                and len(stmt.target.elts) >= 2
                and isinstance(stmt.target.elts[0], ast.Name)
            ):
                b_loop.index_vars.add(stmt.target.elts[0].id)
        if iter_roots:
            for n in ast.walk(stmt.target):
                if isinstance(n, ast.Name):
                    b_loop.container_owners.setdefault(n.id, set()).update(iter_roots)
        inner_exits: list[_SandboxFlow] = []
        for _ in range(2):
            b_loop.terminated = False
            for sub in stmt.body:
                b_loop._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=inner_exits,
                )
        for sub in stmt.orelse:
            b_loop._exec_stmt(
                sub,
                is_last=False,
                in_helper=in_helper,
                allow_helper_print=allow_helper_print,
                in_branch=True,
                helper_returns=helper_returns,
                loop_exits=inner_exits,
            )
        for ex in inner_exits:
            ex.terminated = False
        b_loop.terminated = False
        self._merge_branches([pre, b_loop, *inner_exits])

    def _exec_while(
        self,
        stmt: ast.AST,
        in_helper: bool,
        allow_helper_print: bool,
        helper_returns: list[tuple[_Taint, bool]] | None,
        loop_exits: list[_SandboxFlow] | None,
    ) -> None:
        self.eval_expr(stmt.test)
        b_then = self._clone()
        for sub in stmt.body:
            b_then._exec_stmt(
                sub,
                is_last=False,
                in_helper=in_helper,
                allow_helper_print=allow_helper_print,
                in_branch=True,
                helper_returns=helper_returns,
                loop_exits=loop_exits,
            )
        if stmt.orelse:
            b_else = self._clone()
            for sub in stmt.orelse:
                b_else._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            self._merge_branches([b_then, b_else])
        else:
            self._merge_branches([b_then, self._clone()])

    def _exec_try(
        self,
        stmt: ast.AST,
        in_helper: bool,
        allow_helper_print: bool,
        in_branch: bool,
        helper_returns: list[tuple[_Taint, bool]] | None,
        loop_exits: list[_SandboxFlow] | None,
    ) -> None:
        b_try = self._clone()
        b_try.ever_untainted = set()
        b_try.non_init_untainted = set()
        for sub in stmt.body:
            b_try._exec_stmt(
                sub,
                is_last=False,
                in_helper=in_helper,
                allow_helper_print=allow_helper_print,
                in_branch=True,
                in_try=not in_branch,
                helper_returns=helper_returns,
                loop_exits=loop_exits,
            )
        untainted_in_try = set(b_try.non_init_untainted)
        for sub in stmt.orelse:
            b_try._exec_stmt(
                sub,
                is_last=False,
                in_helper=in_helper,
                allow_helper_print=allow_helper_print,
                in_branch=True,
                helper_returns=helper_returns,
                loop_exits=loop_exits,
            )
        try_has_untrusted = any(
            (
                isinstance(sub_n, ast.Constant)
                and (
                    (
                        not isinstance(sub_n.value, bool)
                        and isinstance(sub_n.value, (int, float))
                        and sub_n.value != 0
                    )
                    or (isinstance(sub_n.value, str) and _str_has_suspicious_digits(sub_n.value))
                )
            )
            or (
                isinstance(sub_n, ast.Name)
                and isinstance(sub_n.ctx, ast.Load)
                and sub_n.id not in self.imported
                and sub_n.id not in _PY_BUILTINS
                and sub_n.id not in self.helper_fns
                and (
                    sub_n.id in self.non_init_untainted
                    or (sub_n.id in self.assigned and self.taint.get(sub_n.id) not in _USABLE_TAINT)
                )
            )
            for st_b in stmt.body
            for sub_n in ast.walk(st_b)
        )
        branches = [b_try]
        for h in stmt.handlers:
            b_h = self._clone()
            for bad_v in untainted_in_try:
                b_h._untaint_with_aliases(bad_v)
            if h.name:
                b_h._set_var(h.name, "none")
                if not try_has_untrusted and not untainted_in_try:
                    b_h.exc_vars.add(h.name)
            for sub in h.body:
                b_h._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    in_except=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            branches.append(b_h)
        self._merge_branches(branches)
        for sub in stmt.finalbody:
            self._exec_stmt(
                sub,
                is_last=False,
                in_helper=in_helper,
                allow_helper_print=allow_helper_print,
                in_branch=True,
                helper_returns=helper_returns,
                loop_exits=loop_exits,
            )
