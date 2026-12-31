from __future__ import annotations

import time

from session_svc.claims.code_check.strings import _SANDBOX_MAX_STEPS


class FlowState:
    def _tick(self) -> bool:
        """Enforce global AST work + wall-clock budget across all clones/loops/helpers (M5)."""
        self.budget[0] += 1
        if self.budget[0] > _SANDBOX_MAX_STEPS or (
            self.budget[1] is not None and time.monotonic() >= self.budget[1]
        ):
            self.rejected = True
            return False
        return True

    def _clear_binding(self, name: str) -> None:
        self.taint.pop(name, None)
        self.imported_modules.pop(name, None)
        self.imported_from_mod.pop(name, None)
        self.zero_vars.discard(name)
        self.one_vars.discard(name)
        self.empty_containers.discard(name)
        self.stringio_vars.discard(name)
        self.stringio_cls.discard(name)
        self.trusted_mod_aliases.pop(name, None)
        self.trusted_loader_fns.discard(name)
        self.trusted_path_cls.discard(name)
        self.trusted_path_mods.discard(name)
        self.path_vars.discard(name)
        self.safe_path_str_vars.pop(name, None)
        self.sql_str_vars.pop(name, None)
        self.safe_sqlite_conns.discard(name)
        self.inmem_duckdb_conns.discard(name)
        self.small_int_vars.pop(name, None)
        self.excel_writer_vars.discard(name)
        self.plot_objs.discard(name)
        self.helper_fns.pop(name, None)
        self.lambda_fns.pop(name, None)
        self.exc_vars.discard(name)
        self.aliases.pop(name, None)
        self.container_owners.pop(name, None)
        self.str_vars.discard(name)
        self.index_vars.discard(name)
        self.display_opt_vars.discard(name)
        self.option_setter_fns.discard(name)
        self.constructed_containers.discard(name)
