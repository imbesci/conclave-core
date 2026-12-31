from __future__ import annotations

import ast
from typing import Any

from session_svc.claims.code_check.flow.assignments import Assignments
from session_svc.claims.code_check.flow.call_arguments import CallArguments
from session_svc.claims.code_check.flow.callbacks import Callbacks
from session_svc.claims.code_check.flow.calls import Calls
from session_svc.claims.code_check.flow.database_calls import DatabaseCalls
from session_svc.claims.code_check.flow.expression_kinds import ExpressionKinds
from session_svc.claims.code_check.flow.expressions import Expressions
from session_svc.claims.code_check.flow.own_functions import OwnFunctions
from session_svc.claims.code_check.flow.printing import Printing
from session_svc.claims.code_check.flow.state import FlowState
from session_svc.claims.code_check.flow.statements import Statements
from session_svc.claims.code_check.flow.unit_keys import UnitKeys
from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT, _Taint


class _SandboxFlow(
    FlowState,
    ExpressionKinds,
    UnitKeys,
    Assignments,
    Expressions,
    Callbacks,
    DatabaseCalls,
    Printing,
    Calls,
    CallArguments,
    OwnFunctions,
    Statements,
):
    """Positive data-flow tracker for sandbox Python snippets.

    A figure printed by a sandbox step counts as ``calculated`` only when every computed value printed along the
    output path traces back to loaded files/tables (or prior-cell data variables) using valid arithmetic — never
    hardcoded numbers, ``sum([500, 499])``, in-memory ``StringIO``/``DataFrame`` literals, or control-flow laundering.
    """

    def __init__(self) -> None:
        self.taint: dict[str, _Taint] = {}
        self.assigned: set[str] = set()
        self.imported: set[str] = set()
        self.imported_modules: dict[str, str] = {}
        self.imported_from_mod: dict[str, tuple[str, str]] = {}
        self.zero_vars: set[str] = set()
        self.one_vars: set[str] = set()
        self.empty_containers: set[str] = set()
        self.stringio_vars: set[str] = set()
        self.stringio_cls: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.container_owners: dict[str, set[str]] = {}
        self.helper_fns: dict[str, ast.FunctionDef] = {}
        self.lambda_fns: dict[str, ast.Lambda] = {}
        self.exc_vars: set[str] = set()
        self.trusted_mod_aliases: dict[str, str] = {}
        self.trusted_loader_fns: set[str] = set()
        self.trusted_path_cls: set[str] = set()
        self.trusted_path_mods: set[str] = set()
        self.path_vars: set[str] = set()
        self.safe_path_str_vars: dict[str, str] = {}
        self.sql_str_vars: dict[str, str] = {}
        self.safe_sqlite_conns: set[str] = set()
        self.inmem_duckdb_conns: set[str] = set()
        self.small_int_vars: dict[str, int] = {}
        self.excel_writer_vars: set[str] = set()
        self.plot_objs: set[str] = set()
        self.ever_untainted: set[str] = set()
        self.non_init_untainted: set[str] = set()
        self.walrus_vars: set[str] = set()
        self.str_vars: set[str] = set()
        self.index_vars: set[str] = set()
        self.display_opt_vars: set[str] = set()
        self.option_setter_fns: set[str] = set()
        self.constructed_containers: set[str] = set()
        self.mutated_unit_fields: set[str] = set()
        self._last_call_is_void: bool = False
        self._last_call_is_nonfinal_ok: bool = False
        self._last_helper_has_non_none_ret: bool = False
        self.call_depth = 0
        self.budget: list[Any] = [0, None]
        self.has_exported_file = False
        self.terminated = False
        self.rejected = False
        self.has_tainted_output = False

    def _clone(self) -> _SandboxFlow:
        c = _SandboxFlow()
        c.taint = dict(self.taint)
        c.assigned = set(self.assigned)
        c.imported = set(self.imported)
        c.imported_modules = dict(self.imported_modules)
        c.imported_from_mod = dict(self.imported_from_mod)
        c.zero_vars = set(self.zero_vars)
        c.one_vars = set(self.one_vars)
        c.empty_containers = set(self.empty_containers)
        c.stringio_vars = set(self.stringio_vars)
        c.stringio_cls = set(self.stringio_cls)
        c.aliases = dict(self.aliases)
        c.container_owners = {k: set(v) for k, v in self.container_owners.items()}
        c.helper_fns = dict(self.helper_fns)
        c.lambda_fns = dict(self.lambda_fns)
        c.exc_vars = set(self.exc_vars)
        c.trusted_mod_aliases = dict(self.trusted_mod_aliases)
        c.trusted_loader_fns = set(self.trusted_loader_fns)
        c.trusted_path_cls = set(self.trusted_path_cls)
        c.trusted_path_mods = set(self.trusted_path_mods)
        c.path_vars = set(self.path_vars)
        c.safe_path_str_vars = dict(self.safe_path_str_vars)
        c.sql_str_vars = dict(self.sql_str_vars)
        c.safe_sqlite_conns = set(self.safe_sqlite_conns)
        c.inmem_duckdb_conns = set(self.inmem_duckdb_conns)
        c.small_int_vars = dict(self.small_int_vars)
        c.excel_writer_vars = set(self.excel_writer_vars)
        c.plot_objs = set(self.plot_objs)
        c.ever_untainted = set(self.ever_untainted)
        c.non_init_untainted = set(self.non_init_untainted)
        c.walrus_vars = set(self.walrus_vars)
        c.str_vars = set(self.str_vars)
        c.index_vars = set(self.index_vars)
        c.display_opt_vars = set(self.display_opt_vars)
        c.option_setter_fns = set(self.option_setter_fns)
        c.constructed_containers = set(self.constructed_containers)
        c.mutated_unit_fields = set(self.mutated_unit_fields)
        c.call_depth = self.call_depth
        c.budget = self.budget
        c.has_exported_file = self.has_exported_file
        return c

    def _merge_branch_facts(self, branches: list[_SandboxFlow]) -> None:
        all_assigned = set().union(*(b.assigned for b in branches))
        merged_non_init_untainted = set.union(*(b.non_init_untainted for b in branches))
        for name in all_assigned:
            self.assigned.add(name)
            taints = [b.taint.get(name, "none") for b in branches if name in b.assigned]
            if taints and all(t in _USABLE_TAINT for t in taints):
                self.taint[name] = "data"
            elif (
                name not in merged_non_init_untainted
                and any(b.taint.get(name) in _USABLE_TAINT for b in branches)
                and all(
                    (b.taint.get(name) in _USABLE_TAINT)
                    or (name in (b.zero_vars | b.one_vars | b.empty_containers))
                    for b in branches
                )
            ):
                self.taint[name] = "data"
            else:
                self.taint[name] = "none"
                if not all(name in b.zero_vars for b in branches):
                    self.zero_vars.discard(name)
                if not all(name in b.one_vars for b in branches):
                    self.one_vars.discard(name)
        self.imported = set.union(*(b.imported for b in branches))
        self.imported_modules = {
            k: v
            for k, v in branches[0].imported_modules.items()
            if all(b.imported_modules.get(k) == v for b in branches[1:])
        }
        self.imported_from_mod = {
            k: v
            for k, v in branches[0].imported_from_mod.items()
            if all(b.imported_from_mod.get(k) == v for b in branches[1:])
        }
        self.trusted_mod_aliases = {
            k: v
            for k, v in branches[0].trusted_mod_aliases.items()
            if all(b.trusted_mod_aliases.get(k) == v for b in branches[1:])
        }
        self.trusted_loader_fns = set.intersection(*(b.trusted_loader_fns for b in branches))
        self.trusted_path_cls = set.intersection(*(b.trusted_path_cls for b in branches))
        self.trusted_path_mods = set.intersection(*(b.trusted_path_mods for b in branches))
        self.path_vars = set.intersection(*(b.path_vars for b in branches))
        self.safe_path_str_vars = {
            k: v
            for k, v in branches[0].safe_path_str_vars.items()
            if all(b.safe_path_str_vars.get(k) == v for b in branches[1:])
        }
        self.sql_str_vars = {
            k: v
            for k, v in branches[0].sql_str_vars.items()
            if all(b.sql_str_vars.get(k) == v for b in branches[1:])
        }
        self.safe_sqlite_conns = set.intersection(*(b.safe_sqlite_conns for b in branches))
        self.inmem_duckdb_conns = set.union(*(b.inmem_duckdb_conns for b in branches))
        self.small_int_vars = {
            k: v
            for k, v in branches[0].small_int_vars.items()
            if all(b.small_int_vars.get(k) == v for b in branches[1:])
        }
        self.excel_writer_vars = set.intersection(*(b.excel_writer_vars for b in branches))
        self.plot_objs = set.intersection(*(b.plot_objs for b in branches))
        self.empty_containers = set.intersection(*(b.empty_containers for b in branches))
        self.helper_fns = {
            k: v
            for k, v in branches[0].helper_fns.items()
            if all(b.helper_fns.get(k) is v for b in branches[1:])
        }
        self.lambda_fns = {
            k: v
            for k, v in branches[0].lambda_fns.items()
            if all(b.lambda_fns.get(k) is v for b in branches[1:])
        }
        for b in branches:
            for k, owners in b.container_owners.items():
                self.container_owners.setdefault(k, set()).update(owners)
        self.stringio_vars = set.union(*(b.stringio_vars for b in branches))
        self.stringio_cls = set.union(*(b.stringio_cls for b in branches))
        self.ever_untainted = set.union(*(b.ever_untainted for b in branches))
        self.non_init_untainted = merged_non_init_untainted
        self.str_vars = set.union(*(b.str_vars for b in branches))
        self.index_vars = set.intersection(*(b.index_vars for b in branches))
        self.display_opt_vars = set.union(*(b.display_opt_vars for b in branches))
        self.option_setter_fns = set.union(*(b.option_setter_fns for b in branches))
        self.constructed_containers = set.union(*(b.constructed_containers for b in branches))
        self.mutated_unit_fields = set.union(*(b.mutated_unit_fields for b in branches))
        self.has_exported_file = self.has_exported_file or any(b.has_exported_file for b in branches)
        self.has_tainted_output = self.has_tainted_output or any(b.has_tainted_output for b in branches)

    def _merge_branches(self, branches: list[_SandboxFlow]) -> None:
        """Conservatively merge control-flow branches: intersect trusted bindings, union untrusted/StringIO flags."""
        if not branches:
            return
        if any(b.rejected for b in branches):
            self.rejected = True
            return
        live = [b for b in branches if not b.terminated]
        if not live:
            self.terminated = True
            return
        branches = live
        self._merge_branch_facts(branches)
