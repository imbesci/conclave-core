"""Structural guard ensuring every core viewer/room endpoint uses the shared viewer_access helper.

If someone adds a new FastAPI route that takes a viewer/actor parameter or exposes room content
without going through ``session_svc.access.viewer_access``, this test fails immediately and points to
the missing route.
"""

from __future__ import annotations

import ast
import pathlib
from typing import Any

from fastapi.routing import APIRoute

SESSION_SVC_DIR = (
    pathlib.Path(__file__).resolve().parents[3] / "services" / "session-svc" / "src" / "session_svc"
)


VIEWER_ACCESS_PACKAGE = "access.viewer_access"


VIEWER_ACCESS_FUNCTIONS = frozenset(
    {
        "require_active_principal",
        "room_scope",
        "own_rooms_scope",
        "thread_root_visible",
        "hidden_thread_roots",
        "live_thread_visibility",
        "effective_thread_visibility",
        "visible_thread",
        "message_visible_in_scope",
        "visible_message",
        "visible_task",
        "visible_artifact_scope",
        "visible_artifact",
        "approval_has_compliance_stage",
        "compliance_may_see_space_item",
        "viewer_may_read_approval",
        "cancel_member_work_in_space",
        "approval_still_authorized_to_send",
    }
)


CENTRAL_ROLE_HELPERS = frozenset(
    {
        ("access.viewer_access.approvals", "compliance_may_see_space_item"),
        ("access.viewer_access.approvals", "viewer_may_read_approval"),
        ("access.viewer_access.cancelling", "approval_still_authorized_to_send"),
        ("approvals.stages", "can_decide_approval_stage"),
        ("approvals.confirmations", "stage_key"),
        ("approvals.confirmations", "stage_spec"),
        ("features.validation", "can_decide_feature_stage"),
        ("calculators.library.promotion_stages", "can_decide_promotion_stage"),
        ("memory.change_stages", "can_decide_memory_change_stage"),
        ("pages.sharing", "can_decide_page_share"),
        ("widgets.sharing.rules", "can_decide_widget_share"),
        ("notifications.event_notices.settling", "deciders"),
        ("config.playbook_access", "can_view_playbook"),
    }
)


def _collect_routes(obj: Any, prefix: str = "") -> list[tuple[str, APIRoute]]:
    out: list[tuple[str, APIRoute]] = []
    for r in getattr(obj, "routes", []):
        if isinstance(r, APIRoute):
            out.append((prefix + r.path, r))
        elif hasattr(r, "original_router"):
            sub_prefix = prefix + getattr(getattr(r, "include_context", None), "prefix", "")
            out.extend(_collect_routes(r.original_router, sub_prefix))
    return out


def _module_name(path: pathlib.Path) -> str:
    parts = path.relative_to(SESSION_SVC_DIR).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _is_viewer_access(mod: str) -> bool:
    return mod == VIEWER_ACCESS_PACKAGE or mod.startswith(f"{VIEWER_ACCESS_PACKAGE}.")


def _build_call_graph() -> tuple[dict[tuple[str, str], set[str]], dict[str, dict[str, tuple[str, str]]]]:
    func_calls: dict[tuple[str, str], set[str]] = {}
    mod_imports: dict[str, dict[str, tuple[str, str]]] = {}

    for py in sorted(SESSION_SVC_DIR.rglob("*.py")):
        tree = ast.parse(py.read_text(), filename=str(py))
        mod = _module_name(py)
        imp = mod_imports.setdefault(mod, {})
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("session_svc."):
                tmod = node.module.removeprefix("session_svc.")
                for alias in node.names:
                    imp[alias.asname or alias.name] = (tmod, alias.name)

        class _Visitor(ast.NodeVisitor):
            def __init__(self, module_name: str) -> None:
                self._mod = module_name

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                calls = func_calls.setdefault((self._mod, node.name), set())
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        f = sub.func
                        if isinstance(f, ast.Name):
                            calls.add(f.id)
                        elif isinstance(f, ast.Attribute):
                            calls.add(f.attr)
                            if f.attr == "to_thread" and sub.args and isinstance(sub.args[0], ast.Name):
                                calls.add(sub.args[0].id)
                self.generic_visit(node)

            visit_AsyncFunctionDef = visit_FunctionDef

        _Visitor(mod).visit(tree)

    return func_calls, mod_imports


def _uses_viewer_access(
    mod: str,
    fn_name: str,
    func_calls: dict[tuple[str, str], set[str]],
    mod_imports: dict[str, dict[str, tuple[str, str]]],
    *,
    depth: int = 0,
    seen: set[tuple[str, str]] | None = None,
) -> set[str]:
    seen = seen if seen is not None else set()
    if (mod, fn_name) in seen or depth > 12:
        return set()
    seen.add((mod, fn_name))
    direct = func_calls.get((mod, fn_name), set())
    found = set(direct & VIEWER_ACCESS_FUNCTIONS)

    def _resolve(cur_mod: str, sym: str, hops: int = 0) -> tuple[str, str] | None:
        if hops > 4:
            return None
        if _is_viewer_access(cur_mod) and sym in VIEWER_ACCESS_FUNCTIONS:
            return (cur_mod, sym)
        if (cur_mod, sym) in func_calls:
            return (cur_mod, sym)
        imp = mod_imports.get(cur_mod, {})
        if sym in imp:
            tmod, tname = imp[sym]
            return _resolve(tmod, tname, hops + 1)
        return None

    for callee in direct:
        target = _resolve(mod, callee)
        if target:
            tmod, tname = target
            if _is_viewer_access(tmod) and tname in VIEWER_ACCESS_FUNCTIONS:
                found.add(tname)
            else:
                found |= _uses_viewer_access(tmod, tname, func_calls, mod_imports, depth=depth + 1, seen=seen)
    return found
