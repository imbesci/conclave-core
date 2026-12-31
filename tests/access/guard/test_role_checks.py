from __future__ import annotations

import ast

from tests.access.guard.allowed_role_checks import ROLE_CHECK_ALLOWLIST
from tests.access.guard.helpers import (
    CENTRAL_ROLE_HELPERS,
    SESSION_SVC_DIR,
    _build_call_graph,
    _collect_routes,
    _is_viewer_access,
    _module_name,
    _uses_viewer_access,
)

ROLE_CHECK_STRINGS = frozenset(
    {"is_compliance", "super_admin", "compliance_admin", "platform_admin", "division_admin"}
)


ROLE_CHECK_CALLS = frozenset({"can", "can_any", "require_permission", "permission_scopes", "permissions_of"})


def _collect_role_checks() -> dict[tuple[str, str], set[str]]:
    """Map ``(module, function)`` -> direct Compliance/admin role checks found in its AST."""
    out: dict[tuple[str, str], set[str]] = {}
    for py in sorted(SESSION_SVC_DIR.rglob("*.py")):
        tree = ast.parse(py.read_text(), filename=str(py))
        mod = _module_name(py)

        class _RoleVisitor(ast.NodeVisitor):
            def __init__(self, module_name: str) -> None:
                self._mod = module_name

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                hits: set[str] = set()
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Constant)
                        and isinstance(sub.value, str)
                        and sub.value in ROLE_CHECK_STRINGS
                    ):
                        hits.add(sub.value)
                    elif isinstance(sub, ast.Attribute) and sub.attr == "is_compliance":
                        hits.add("is_compliance")
                    elif isinstance(sub, ast.Call):
                        f = sub.func
                        name = (
                            f.id
                            if isinstance(f, ast.Name)
                            else (f.attr if isinstance(f, ast.Attribute) else "")
                        )
                        if name in ROLE_CHECK_CALLS:
                            hits.add(name)
                if hits:
                    out[(self._mod, node.name)] = hits
                self.generic_visit(node)

            visit_AsyncFunctionDef = visit_FunctionDef

        _RoleVisitor(mod).visit(tree)
    return out


def _direct_role_checks(
    mod: str,
    fn_name: str,
    func_calls: dict[tuple[str, str], set[str]],
    mod_imports: dict[str, dict[str, tuple[str, str]]],
    role_hits: dict[tuple[str, str], set[str]],
    *,
    depth: int = 0,
    seen: set[tuple[str, str]] | None = None,
) -> set[str]:
    """Return any Compliance/admin role checks reachable from ``(mod, fn_name)`` outside centralized helpers."""
    seen = seen if seen is not None else set()
    if (
        (mod, fn_name) in seen
        or depth > 6
        or _is_viewer_access(mod)
        or (mod, fn_name) in CENTRAL_ROLE_HELPERS
    ):
        return set()
    seen.add((mod, fn_name))
    found: set[str] = set()
    if (mod, fn_name) in role_hits:
        found.add(f"{mod}.{fn_name}:{sorted(role_hits[(mod, fn_name)])}")
    for callee in func_calls.get((mod, fn_name), set()):
        target = (mod, callee) if (mod, callee) in func_calls else mod_imports.get(mod, {}).get(callee)
        if target:
            found |= _direct_role_checks(
                target[0], target[1], func_calls, mod_imports, role_hits, depth=depth + 1, seen=seen
            )
    return found


def test_room_content_routes_do_not_bypass_viewer_access_with_role_checks(apps):
    """Fail if any endpoint (especially one that calls viewer_access) performs an unlisted direct Compliance or
    admin role check that could skip room/item visibility rules (Findings 2 & 3)."""
    from session_svc.app import app

    func_calls, mod_imports = _build_call_graph()
    role_hits = _collect_role_checks()
    routes = _collect_routes(app)

    for forbidden in (
        ("GET", "/v1/approvals"),
        ("GET", "/v1/approvals/{approval_id}"),
        ("GET", "/v1/lineage"),
        ("GET", "/v1/citations"),
        ("GET", "/v1/tasks/{task_id}/details"),
        ("GET", "/v1/spaces/{space_id}/messages"),
        ("GET", "/v1/spaces/{space_id}/messages/page"),
        ("GET", "/v1/spaces/{space_id}/messages/{message_id}"),
        ("GET", "/v1/spaces/{space_id}/memories"),
        ("GET", "/v1/artifacts/{artifact_id}"),
        ("POST", "/v1/search"),
    ):
        assert forbidden not in ROLE_CHECK_ALLOWLIST, (
            f"Content read route {forbidden} must not bypass viewer_access!"
        )

    violations: list[str] = []
    for full_path, route in sorted(routes, key=lambda x: (x[0], sorted(x[1].methods))):
        ep = route.endpoint
        mod = ep.__module__.removeprefix("session_svc.")
        fn = ep.__name__
        hits = _direct_role_checks(mod, fn, func_calls, mod_imports, role_hits)
        if not hits:
            continue
        for method in sorted(route.methods):
            if (method, full_path) not in ROLE_CHECK_ALLOWLIST:
                violations.append(f"{method} {full_path} ({mod}.{fn}) -> {sorted(hits)}")

    assert not violations, (
        "Routes may not inspect Compliance/admin roles outside session_svc.access.viewer_access "
        "(use compliance_may_see_space_item / viewer_may_read_approval instead):\n- "
        + "\n- ".join(violations)
    )


def test_guard_catches_role_bypass_after_calling_viewer_access():
    """Self-test: a handler that calls require_active_principal AND THEN checks is_compliance to skip
    membership/visibility checks passes the basic helper check but FAILS the role-bypass guard."""
    func_calls = {("leaky_api", "read_private_draft"): {"require_active_principal", "execute"}}
    mod_imports = {
        "leaky_api": {"require_active_principal": ("access.viewer_access.rooms", "require_active_principal")}
    }
    role_hits = {("leaky_api", "read_private_draft"): {"is_compliance"}}

    assert _uses_viewer_access("leaky_api", "read_private_draft", func_calls, mod_imports)
    assert _direct_role_checks("leaky_api", "read_private_draft", func_calls, mod_imports, role_hits), (
        "Guard failed to catch a handler that called viewer_access and then checked is_compliance!"
    )

    safe_calls = {
        ("safe_api", "read_private_draft"): {"require_active_principal", "compliance_may_see_space_item"}
    }
    safe_imports = {
        "safe_api": {
            "require_active_principal": ("access.viewer_access.rooms", "require_active_principal"),
            "compliance_may_see_space_item": ("access.viewer_access.rooms", "compliance_may_see_space_item"),
        }
    }
    assert not _direct_role_checks("safe_api", "read_private_draft", safe_calls, safe_imports, {})
