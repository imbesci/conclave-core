from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from session_svc.claims.code_check.syntax import _SAFE_ADJ_UNIT_FIELDS

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


def _is_unit_field_fval(fv: ast.FormattedValue, flow: _SandboxFlow) -> bool:
    """M-3 + L-2: True ONLY for a direct unit/currency field lookup (`r['unit']`, `r.currency`) on a plain variable
    row from loaded data where neither that unit field was mutated anywhere (`df['unit'] = ...`, `{'unit': ...}`,
    `df[dyn] = ...`) nor the row/owner came from a constructed container, `Series`/`DataFrame`, or helper return!"""
    if fv.format_spec is not None or "*" in flow.mutated_unit_fields:
        return False
    val = fv.value
    if (
        isinstance(val, ast.Subscript)
        and isinstance(val.slice, ast.Constant)
        and isinstance(val.slice.value, str)
    ):
        fld = val.slice.value.strip().casefold()
        recv = val.value
    elif isinstance(val, ast.Attribute):
        fld = val.attr.strip().casefold()
        recv = val.value
    else:
        return False
    if fld not in _SAFE_ADJ_UNIT_FIELDS or fld in flow.mutated_unit_fields:
        return False
    if not isinstance(recv, ast.Name):
        return False
    if recv.id in flow.constructed_containers:
        return False
    return not (flow.container_owners.get(recv.id, set()) & flow.constructed_containers)


class UnitKeys:
    def _record_unit_fields_in_ast(self, node: ast.AST) -> None:
        """L-2: Record any unit/currency field name created via dict/rename/agg/to_frame/reset_index/SQL."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                low = sub.value.strip().casefold()
                if low in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(low)

    def _record_dict_unit_keys(self, node: ast.AST) -> None:
        if isinstance(node, ast.Dict):
            for k in node.keys:
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and k.value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
                ):
                    self.mutated_unit_fields.add(k.value.strip().casefold())
        elif isinstance(node, ast.DictComp):
            self.mutated_unit_fields.add("*")
