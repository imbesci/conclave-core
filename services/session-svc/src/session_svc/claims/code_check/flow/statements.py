from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from session_svc.claims.code_check.flow.block_statements import BlockStatements
from session_svc.claims.code_check.flow.simple_statements import SimpleStatements
from session_svc.claims.code_check.python_rules.loaders import _TRUSTED_LOADER_MODULES
from session_svc.claims.code_check.python_rules.taint import _PY_BUILTINS, _USABLE_TAINT, _Taint
from session_svc.claims.code_check.strings import _str_has_suspicious_digits
from session_svc.claims.code_check.syntax import _SAFE_ADJ_UNIT_FIELDS, _is_plain_str_decoration, _root_name

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


class Statements(SimpleStatements, BlockStatements):
    def _exec_import(self, stmt: ast.AST) -> None:
        for alias in stmt.names:
            local = alias.asname or alias.name.split(".")[0]
            self._clear_binding(local)
            self.imported.add(local)
            self.imported_modules[local] = alias.name
            if alias.name in _TRUSTED_LOADER_MODULES:
                self.trusted_mod_aliases[local] = alias.name
            elif alias.name == "pathlib":
                self.trusted_path_mods.add(local)

    def _note_mutated_unit_field(self, sl) -> None:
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

    def _exec_assert(self, stmt: ast.AST) -> None:
        self.eval_expr(stmt.test)
        if stmt.msg is not None:
            self.eval_expr(stmt.msg)
            if not (
                isinstance(stmt.msg, ast.Constant)
                and isinstance(stmt.msg.value, str)
                and not _str_has_suspicious_digits(stmt.msg.value)
            ):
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
            self._exec_import(stmt)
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
            self._note_mutated_unit_field(sl)
            rt = self.eval_expr(stmt.value)
            key_ok = self._is_safe_subscript_key(sl)
            if not key_ok:
                self._untaint_with_aliases(vname)
                return
            self._exec_item_augmentation(stmt, rt, vname)
        else:
            self._exec_block_or_ending(
                stmt, in_helper, allow_helper_print, in_branch, in_except, is_last, helper_returns, loop_exits
            )

    def _exec_block_or_ending(
        self,
        stmt: ast.stmt,
        in_helper,
        allow_helper_print,
        in_branch,
        in_except,
        is_last,
        helper_returns,
        loop_exits,
    ) -> None:
        if isinstance(stmt, ast.With):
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
            self._exec_assert(stmt)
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
