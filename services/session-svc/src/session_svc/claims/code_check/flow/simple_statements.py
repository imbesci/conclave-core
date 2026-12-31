from __future__ import annotations

import ast

from session_svc.claims.code_check.python_methods import _SANDBOX_SAFE_READ_METHODS
from session_svc.claims.code_check.python_rules.loaders import _SANDBOX_STRINGIO, _TRUSTED_LOADER_MODULES
from session_svc.claims.code_check.python_rules.plotting import _SANDBOX_PLOT_MODULES
from session_svc.claims.code_check.python_rules.safe_calls import _SANDBOX_SAFE_CALL_MODULES
from session_svc.claims.code_check.python_rules.scales import _SANDBOX_SCALES
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT
from session_svc.claims.code_check.syntax import _num_literal


class SimpleStatements:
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
