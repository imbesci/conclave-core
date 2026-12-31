from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from session_svc.claims.code_check.export_paths import _is_safe_export_path_str

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


def _is_safe_file_path_arg(node: ast.AST, flow: _SandboxFlow) -> bool:
    if flow._is_path_expr(node):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        s = node.value.lstrip()
        if not s or s.startswith(("{", "[", "<")) or "\n" in s:
            return False
        return bool(
            re.search(r"\.(?:json|jsonl|ndjson|html|htm|csv|tsv|txt|xml)$", s.rstrip(), re.IGNORECASE)
        )
    return False


def _extract_export_path_str(node: ast.AST, flow: _SandboxFlow) -> str | None:
    """Resolve a literal / Path / `/` / `os.path.join` export path expression into a single concrete path string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return flow.safe_path_str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        lp = _extract_export_path_str(node.left, flow)
        rp = _extract_export_path_str(node.right, flow)
        if lp is None or rp is None:
            return None
        if rp.replace("\\", "/").startswith("/"):
            return rp
        return f"{lp.rstrip('/')}/{rp}"
    if isinstance(node, ast.Call):
        is_path_ctor = (isinstance(node.func, ast.Name) and node.func.id in flow.trusted_path_cls) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in flow.trusted_path_mods
            and node.func.attr in ("Path", "PosixPath", "PurePath")
        )
        is_os_join = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "path"
            and isinstance(node.func.value.value, ast.Name)
            and flow.imported_modules.get(node.func.value.value.id) == "os"
        )
        if (is_path_ctor or is_os_join) and node.args and not node.keywords:
            segs: list[str] = []
            for a in node.args:
                ap = _extract_export_path_str(a, flow)
                if ap is None:
                    return None
                if ap.replace("\\", "/").startswith("/"):
                    segs = [ap]
                else:
                    segs.append(ap)
            return "/".join(s.rstrip("/") if i < len(segs) - 1 else s for i, s in enumerate(segs))
    return None


def _is_safe_export_target(node: ast.AST, flow: _SandboxFlow) -> bool:
    """M-2 + M-4 + L-3: Validate an export destination (clean relative or `/workspace`/`/work`/`/tmp` path or safe `ExcelWriter`)."""
    if isinstance(node, ast.Name) and node.id in flow.excel_writer_vars:
        return True
    resolved = _extract_export_path_str(node, flow)
    return resolved is not None and _is_safe_export_path_str(resolved)
