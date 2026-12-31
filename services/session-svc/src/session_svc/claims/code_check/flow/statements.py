from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from session_svc.claims.code_check.flow.export_targets import _is_safe_export_target
from session_svc.claims.code_check.python_methods import _SANDBOX_SAFE_READ_METHODS
from session_svc.claims.code_check.python_rules.loaders import (
    _SANDBOX_LOADERS,
    _SANDBOX_STRINGIO,
    _TRUSTED_LOADER_MODULES,
)
from session_svc.claims.code_check.python_rules.plotting import _SANDBOX_PLOT_MODULES
from session_svc.claims.code_check.python_rules.safe_calls import (
    _SANDBOX_SAFE_CALL_MODULES,
    _SANDBOX_SAFE_WITH_CALLS,
)
from session_svc.claims.code_check.python_rules.scales import _SANDBOX_SCALES
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import _str_has_suspicious_digits
from session_svc.claims.code_check.syntax import (
    _SAFE_ADJ_UNIT_FIELDS,
    _is_plain_str_decoration,
    _num_literal,
    _root_name,
)

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


class Statements:
    def _exec_import_from_name(self, alias, mod) -> None:
        local = alias.asname or alias.name
        self._clear_binding(local)
        self.imported.add(local)
        full_sub = f"{mod}.{alias.name}" if mod else alias.name
        self.imported_from_mod[local] = (mod, alias.name)
        if full_sub in _SANDBOX_PLOT_MODULES or full_sub in _SANDBOX_SAFE_CALL_MODULES:
            self.imported_modules[local] = full_sub
        if mod in _TRUSTED_LOADER_MODULES and alias.name in _TRUSTED_LOADER_MODULES[mod]:
            sub_mod = f"{mod}.{alias.name}"
            if sub_mod in _TRUSTED_LOADER_MODULES:
                self.trusted_mod_aliases[local] = sub_mod
            else:
                self.trusted_loader_fns.add(local)
        elif mod == "pathlib" and alias.name in ("Path", "PosixPath", "PurePath"):
            self.trusted_path_cls.add(local)
        elif mod in ("io", "_io") and alias.name in _SANDBOX_STRINGIO:
            self.stringio_cls.add(local)
        elif alias.name in ("set_option", "option_context"):
            self.option_setter_fns.add(local)
        elif mod == "pandas" and alias.name == "options":
            self.display_opt_vars.add(local)

    def _exec_name_augmentation(self, stmt: ast.AST) -> None:
        name = stmt.target.id
        rt = self.eval_expr(stmt.value)
        if isinstance(stmt.op, (ast.Add, ast.Sub)):
            if isinstance(stmt.op, ast.Add) and (name in self.str_vars or self._is_str_expr(stmt.value)):
                self._untaint_with_aliases(name)
            elif rt in _USABLE_TAINT and (self.taint.get(name) in _USABLE_TAINT or name in self.zero_vars):
                self._set_var(name, "data")
            else:
                self._untaint_with_aliases(name)
        elif isinstance(stmt.op, (ast.Mult, ast.Div)):
            rn = _num_literal(stmt.value)
            if isinstance(stmt.op, ast.Mult) and (name in self.str_vars or self._is_str_expr(stmt.value)):
                self._untaint_with_aliases(name)
            elif (
                rt in _USABLE_TAINT and (self.taint.get(name) in _USABLE_TAINT or name in self.one_vars)
            ) or (self.taint.get(name) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES):
                self._set_var(name, "data")
            else:
                self._untaint_with_aliases(name)
        else:
            self._untaint_with_aliases(name)

    def _exec_item_augmentation(self, stmt: ast.AST, rt, vname) -> None:
        if isinstance(stmt.op, (ast.Add, ast.Sub)):
            if isinstance(stmt.op, ast.Add) and self._is_str_expr(stmt.value):
                self._untaint_with_aliases(vname)
            elif rt in _USABLE_TAINT and (
                vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT
            ):
                self.taint[vname] = "data"
                self.empty_containers.discard(vname)
            else:
                self._untaint_with_aliases(vname)
        elif isinstance(stmt.op, (ast.Mult, ast.Div)):
            rn = _num_literal(stmt.value)
            if isinstance(stmt.op, ast.Mult) and self._is_str_expr(stmt.value):
                self._untaint_with_aliases(vname)
            elif (
                rt in _USABLE_TAINT
                and (vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT)
            ) or (self.taint.get(vname) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES):
                self.taint[vname] = "data"
                self.empty_containers.discard(vname)
            else:
                self._untaint_with_aliases(vname)
        else:
            self._untaint_with_aliases(vname)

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

    def _exec_call_statement(self, is_last: bool, in_helper: bool, allow_helper_print: bool, val) -> None:
        fn = (
            val.func.id
            if isinstance(val.func, ast.Name)
            else (val.func.attr if isinstance(val.func, ast.Attribute) else "")
        )
        is_helper_call = isinstance(val.func, ast.Name) and fn in self.helper_fns
        can_print_here = (not in_helper) or allow_helper_print
        t = self._eval_call(val, allow_top_print=can_print_here)
        is_void = self._last_call_is_void
        is_nonfinal_ok = self._last_call_is_nonfinal_ok
        is_tainted_read_stmt = (
            isinstance(val.func, ast.Attribute) and fn in _SANDBOX_SAFE_READ_METHODS and t in _USABLE_TAINT
        )
        if is_last:
            if t in _USABLE_TAINT:
                self.has_tainted_output = True
            elif is_helper_call:
                if self._last_helper_has_non_none_ret:
                    self.rejected = True
            elif not is_void:
                self.rejected = True
        elif not (is_void or is_nonfinal_ok or is_helper_call or is_tainted_read_stmt):
            self.rejected = True

    def _exec_stmt(
        self,
        stmt: ast.AST,
        *,
        is_last: bool,
        in_helper: bool = False,
        allow_helper_print: bool = False,
        in_branch: bool = False,
        in_try: bool = False,
        in_except: bool = False,
        helper_returns: list[tuple[_Taint, bool]] | None = None,
        loop_exits: list[_SandboxFlow] | None = None,
    ) -> None:
        if self.rejected or self.terminated or not self._tick():
            return
        if isinstance(stmt, ast.Return):
            if not in_helper or helper_returns is None:
                self.rejected = True
                return
            if stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None):
                helper_returns.append(("none", True))
            else:
                helper_returns.append((self.eval_expr(stmt.value), False))
            self.terminated = True
            return
        if isinstance(stmt, ast.Import):
            if in_branch and not in_try:
                self.rejected = True
                return
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                self._clear_binding(local)
                self.imported.add(local)
                self.imported_modules[local] = alias.name
                if alias.name in _TRUSTED_LOADER_MODULES:
                    self.trusted_mod_aliases[local] = alias.name
                elif alias.name == "pathlib":
                    self.trusted_path_mods.add(local)
        elif isinstance(stmt, ast.ImportFrom):
            if in_branch and not in_try:
                self.rejected = True
                return
            mod = stmt.module or ""
            for alias in stmt.names:
                if alias.name == "*":
                    self.rejected = True
                    return
                self._exec_import_from_name(alias, mod)
        elif isinstance(stmt, ast.FunctionDef):
            if in_branch or stmt.decorator_list:
                self.rejected = True
                return
            self._clear_binding(stmt.name)
            self.helper_fns[stmt.name] = stmt
        elif isinstance(stmt, ast.Assign):
            t = self.eval_expr(stmt.value)
            for target in stmt.targets:
                self._assign_target(target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            t = self.eval_expr(stmt.value)
            self._assign_target(stmt.target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign):
            pass
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            self._exec_name_augmentation(stmt)
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Subscript):
            vname = _root_name(stmt.target)
            if (
                vname is None
                or vname in self.imported
                or vname in _PY_BUILTINS
                or vname in self.display_opt_vars
            ):
                self.rejected = True
                return
            sl = stmt.target.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                fld = sl.value.strip().casefold()
                if fld in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(fld)
            elif (
                not isinstance(sl, (ast.Slice, ast.Compare))
                and not (isinstance(sl, ast.Constant) and isinstance(sl.value, int))
                and not self._is_index_expr(sl)
            ):
                self.mutated_unit_fields.add("*")
            rt = self.eval_expr(stmt.value)
            key_ok = self._is_safe_subscript_key(sl)
            if not key_ok:
                self._untaint_with_aliases(vname)
                return
            self._exec_item_augmentation(stmt, rt, vname)
        elif isinstance(stmt, ast.With):
            self._exec_with(stmt, in_helper, allow_helper_print, in_branch, helper_returns, loop_exits)
        elif isinstance(stmt, ast.For):
            self._exec_for(stmt, in_helper, allow_helper_print, helper_returns)
        elif isinstance(stmt, ast.If):
            self._exec_while(stmt, in_helper, allow_helper_print, helper_returns, loop_exits)
        elif isinstance(stmt, ast.Try):
            self._exec_try(stmt, in_helper, allow_helper_print, in_branch, helper_returns, loop_exits)
        elif isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                if not isinstance(tgt, ast.Subscript):
                    self.rejected = True
                    return
        elif isinstance(stmt, ast.Assert):
            self.eval_expr(stmt.test)
            if stmt.msg is not None:
                self.eval_expr(stmt.msg)
                if not (
                    isinstance(stmt.msg, ast.Constant)
                    and isinstance(stmt.msg.value, str)
                    and not _str_has_suspicious_digits(stmt.msg.value)
                ):
                    self.rejected = True
        elif isinstance(stmt, ast.Raise):
            if in_except:
                self.terminated = True
            else:
                self.rejected = True
        elif isinstance(stmt, (ast.Break, ast.Continue)):
            if loop_exits is not None:
                loop_exits.append(self._clone())
            self.terminated = True
        elif isinstance(stmt, ast.Pass):
            pass
        elif isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Call):
                self._exec_call_statement(is_last, in_helper, allow_helper_print, val)
                return
            t = self.eval_expr(val)
            if is_last:
                if t in _USABLE_TAINT:
                    self.has_tainted_output = True
                elif not _is_plain_str_decoration(val) or self._output_literal_has_bad_digits(val):
                    self.rejected = True
        else:
            self.rejected = True
