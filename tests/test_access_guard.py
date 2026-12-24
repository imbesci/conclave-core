"""Structural guard ensuring every core viewer/room endpoint uses the shared viewer_access helper.

If someone adds a new FastAPI route that takes a viewer/actor parameter or exposes room content
without going through ``session_svc.viewer_access``, this test fails immediately and points to
the missing route.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
from typing import Any

from fastapi.routing import APIRoute

SESSION_SVC_DIR = pathlib.Path(__file__).resolve().parents[1] / "services" / "session-svc" / "src" / "session_svc"

VIEWER_ACCESS_FUNCTIONS = frozenset(
    {
        "require_active_principal",
        "room_scope",
        "thread_root_visible",
        "hidden_thread_roots",
        "live_thread_visibility",
        "visible_thread",
        "message_visible_in_scope",
        "visible_message",
        "visible_task",
        "visible_artifact_scope",
        "visible_artifact",
    }
)

VIEWER_PARAM_NAMES = frozenset(
    {
        "viewer",
        "actor",
        "principal_id",
        "requested_by",
        "created_by",
        "author",
        "uploaded_by",
        "added_by",
        "decided_by",
        "approver",
        "reviewer",
        "sender",
        "confirmed_by",
        "saved_by",
    }
)

ROOM_CONTENT_PATH_MARKERS = (
    "/spaces",
    "/messages",
    "/artifacts",
    "/tasks",
    "/grids",
    "/monitors",
    "/scenarios",
    "/reviews",
    "/verification",
    "/signoff",
    "/memories",
    "/files",
    "/uploads",
    "/search",
    "/inbox",
    "/approvals",
    "/lineage",
    "/diffs",
    "/notifications",
    "/brief",
    "/question-sets",
    "/skills",
    "/playbooks",
    "/sandbox",
    "/threads",
    "/citations",
    "/channels",
    "/wall-crossings",
    "/audit",
)

# Explicit, reviewed exemptions for endpoints that do NOT route through viewer_access.
# Adding a new room/viewer endpoint requires wiring viewer_access — NOT adding it here.
EXEMPT_ROUTES: dict[tuple[str, str], str] = {
    # SCIM & identity/RBAC provisioning (no room content; admin/IdP callers)
    ("DELETE", "/scim/v2/Users/{principal_id}"): "SCIM user deprovisioning",
    ("GET", "/scim/v2/Users/{principal_id}"): "SCIM user read",
    ("PATCH", "/scim/v2/Users/{principal_id}"): "SCIM user patch",
    ("PUT", "/scim/v2/Users/{principal_id}"): "SCIM user replace",
    ("POST", "/v1/auth/entra-sync"): "IdP JIT user sync",
    ("POST", "/v1/entitlements/events"): "IdP/HR entitlement event ingestion",
    ("POST", "/v1/principals"): "service-authenticated principal seed/upsert",
    ("GET", "/v1/principals/{principal_id}"): "service-authenticated principal profile lookup",
    ("GET", "/v1/roles/{principal_id}"): "service-authenticated role lookup",
    # Space/wall-crossing lifecycle mutations (use _admit/authorize_join or explicit dual-principal active checks)
    ("POST", "/v1/spaces"): "room creation validates creator via _admit/authorize_join",
    ("POST", "/v1/spaces/{space_id}/members"): "member join validates candidate via expire_wall_crossings + _admit",
    ("DELETE", "/v1/spaces/{space_id}/members/{principal_id}"): "member removal mutation",
    ("POST", "/v1/wall-crossings"): "checks active and non-service on both principal_id and requested_by",
    # Filtered admin/catalog reads returning [] / 404 for inactive viewers (can_view_playbook expires wall-crossings)
    ("GET", "/v1/approval-policies"): "filtered admin policy list checks active inline and returns [] for inactive",
    ("GET", "/v1/divisions"): "filtered division list checks active inline and returns [] for inactive",
    ("GET", "/v1/playbooks"): "filtered via can_view_playbook (checks active + expire_wall_crossings)",
    ("GET", "/v1/playbooks/{playbook_id}"): "filtered via can_view_playbook (checks active + expire_wall_crossings)",
    # Parallel-track-owned modules with inline active + expire_wall_crossings + epoch + label checks
    ("POST", "/v1/spaces/{space_id}/fork"): "fix/verification owned; checks active, expire_wall_crossings, epoch, labels inline",
    ("GET", "/v1/monitors"): "fix/features owned; monitor_store.viewer_in checks expire_wall_crossings, active, epoch, labels",
    ("GET", "/v1/monitors/{monitor_id}"): "fix/features owned; monitor_store.visible_monitor checks expire_wall_crossings, active, epoch, labels",
    ("PUT", "/v1/monitors/{monitor_id}"): "fix/features owned; monitor_store.visible_monitor checks expire_wall_crossings, active, epoch, labels",
    ("DELETE", "/v1/monitors/{monitor_id}"): "fix/features owned; monitor_store.visible_monitor checks expire_wall_crossings, active, epoch, labels",
    ("POST", "/v1/monitors/{monitor_id}/{action}"): "fix/features owned; monitor_store.visible_monitor checks expire_wall_crossings, active, epoch, labels",
    ("GET", "/v1/spaces/{space_id}/monitor-drafts/{draft_id}"): "fix/features owned; monitor_store.viewer_in checks expire_wall_crossings, active, epoch, labels",
    ("GET", "/v1/spaces/{space_id}/scenarios"): "fix/features owned; _require_viewer_space checks active, expire_wall_crossings, membership",
    ("POST", "/v1/spaces/{space_id}/scenarios"): "fix/features owned; _require_viewer_space checks active, expire_wall_crossings, membership",
    ("GET", "/v1/scenarios/{scenario_id}"): "fix/features owned; _require_viewer_scenario checks active, expire_wall_crossings, epoch, labels",
    ("POST", "/v1/scenarios/{scenario_id}/workbook-plan"): "fix/features owned; _require_viewer_scenario checks active, expire_wall_crossings, epoch, labels",
    ("POST", "/v1/scenarios/{scenario_id}/versions"): "fix/features owned; _require_viewer_scenario checks active, expire_wall_crossings, epoch, labels",
    ("POST", "/v1/scenarios/{scenario_id}/export-excel"): "fix/features owned; _require_viewer_scenario checks active, expire_wall_crossings, epoch, labels",
    # Internal service / agent-task endpoints (no human viewer parameter; scoped by service caller or active task)
    ("POST", "/v1/approvals"): "agent runtime approval request creation",
    ("GET", "/v1/approvals/{approval_id}/send-check"): "outbound relay send gate verification",
    ("POST", "/v1/artifacts"): "internal service artifact registration",
    ("POST", "/v1/audit/export"): "internal/compliance WORM bundle export trigger",
    ("GET", "/v1/audit/exports"): "internal/compliance WORM bundle listing",
    ("GET", "/v1/audit/verify"): "internal/compliance WORM chain verification",
    ("POST", "/v1/notifications/unsubscribe"): "signed HMAC unsubscribe token redemption",
    ("POST", "/v1/push-subscriptions/remove"): "removes browser push subscription for principal+endpoint (safe on logout/deactivation)",
    ("POST", "/v1/playbooks/{playbook_id}/trigger"): "scheduler service playbook trigger",
    ("POST", "/v1/reviews/{review_id}/apply-text"): "edge worker callback applying stored review edits",
    ("POST", "/v1/sandbox-scopes/check"): "sandbox runtime scope verification",
    ("GET", "/v1/scenarios/templates"): "static built-in scenario templates (gated in edge by _require_active_user)",
    ("GET", "/v1/spaces/{space_id}/epochs/{epoch}"): "internal epoch metadata lookup (expires wall-crossings)",
    ("POST", "/v1/tasks/check-tool-approval"): "agent runtime tool-approval gate",
    ("POST", "/v1/tasks/{task_id}/artifacts"): "agent task artifact creation",
    ("GET", "/v1/tasks/{task_id}/artifacts/{artifact_id}"): "agent task artifact read",
    ("POST", "/v1/tasks/{task_id}/artifacts/{artifact_id}/revise"): "agent task artifact revision",
    ("POST", "/v1/tasks/{task_id}/grids/list"): "agent task grid list tool",
    ("POST", "/v1/tasks/{task_id}/grids/read"): "agent task grid read tool",
    ("GET", "/v1/tasks/{task_id}/history"): "agent task chat history read",
    ("GET", "/v1/tasks/{task_id}/label-set"): "agent task label-set read",
    ("GET", "/v1/tasks/{task_id}/memories"): "agent task pinned memories read",
    ("GET", "/v1/tasks/{task_id}/memories/{memory_id}"): "agent task single memory read",
    ("GET", "/v1/tasks/{task_id}/monitors"): "agent task monitor list",
    ("POST", "/v1/tasks/{task_id}/monitors"): "agent task monitor creation",
    ("POST", "/v1/tasks/{task_id}/monitors/{monitor_id}/pause"): "agent task monitor pause",
    ("POST", "/v1/tasks/{task_id}/reads"): "agent task read_log recording",
    ("POST", "/v1/tasks/{task_id}/result"): "agent background task result submission",
    ("GET", "/v1/tasks/{task_id}/room-files"): "agent task room-files listing",
    ("POST", "/v1/tasks/{task_id}/room-files/read"): "agent task room-files read",
    ("POST", "/v1/tasks/{task_id}/room-files/search"): "agent task room-files search",
    ("POST", "/v1/tasks/{task_id}/sandbox-scope"): "agent task sandbox scope mint",
    ("POST", "/v1/tasks/{task_id}/scenarios"): "agent task scenario creation",
    ("GET", "/v1/tasks/{task_id}/scenarios/{scenario_id}"): "agent task scenario read",
    ("POST", "/v1/tasks/{task_id}/scenarios/{scenario_id}/update"): "agent task scenario update",
    ("GET", "/v1/tasks/{task_id}/skills"): "agent task skills list",
    ("POST", "/v1/tasks/{task_id}/skills/load"): "agent task skill load",
    ("GET", "/v1/tasks/{task_id}/sources"): "agent task cited sources list",
    ("POST", "/v1/tasks/{task_id}/status"): "agent task status transition",
    ("POST", "/v1/wall-crossings/expire"): "manual/cron trigger for wall-crossing expiry job",
}


def _collect_routes(obj: Any, prefix: str = "") -> list[tuple[str, APIRoute]]:
    out: list[tuple[str, APIRoute]] = []
    for r in getattr(obj, "routes", []):
        if isinstance(r, APIRoute):
            out.append((prefix + r.path, r))
        elif hasattr(r, "original_router"):
            sub_prefix = prefix + getattr(getattr(r, "include_context", None), "prefix", "")
            out.extend(_collect_routes(r.original_router, sub_prefix))
    return out


def _build_call_graph() -> tuple[dict[tuple[str, str], set[str]], dict[str, dict[str, tuple[str, str]]]]:
    func_calls: dict[tuple[str, str], set[str]] = {}
    mod_imports: dict[str, dict[str, tuple[str, str]]] = {}

    for py in sorted(SESSION_SVC_DIR.glob("*.py")):
        tree = ast.parse(py.read_text(), filename=str(py))
        mod = py.stem
        imp = mod_imports.setdefault(mod, {})
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level >= 1 and node.module:
                tmod = node.module.split(".")[-1]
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
                self.generic_visit(node)

            visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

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
    if (mod, fn_name) in seen or depth > 8:
        return set()
    seen.add((mod, fn_name))
    direct = func_calls.get((mod, fn_name), set())
    found = set(direct & VIEWER_ACCESS_FUNCTIONS)

    def _resolve(cur_mod: str, sym: str, hops: int = 0) -> tuple[str, str] | None:
        if hops > 4:
            return None
        if cur_mod == "viewer_access" and sym in VIEWER_ACCESS_FUNCTIONS:
            return ("viewer_access", sym)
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
            if tmod == "viewer_access" and tname in VIEWER_ACCESS_FUNCTIONS:
                found.add(tname)
            else:
                found |= _uses_viewer_access(tmod, tname, func_calls, mod_imports, depth=depth + 1, seen=seen)
    return found


def test_every_viewer_and_room_route_uses_shared_viewer_access_helper(apps):
    """Fail if any new viewer-facing or room-content endpoint bypasses session_svc.viewer_access."""
    from session_svc.app import app

    func_calls, mod_imports = _build_call_graph()
    routes = _collect_routes(app)
    assert len(routes) > 200, f"Expected full session_svc route table, found only {len(routes)}"

    # Verify core wrapper helpers still delegate to viewer_access
    for mod, fn in (
        ("file_text", "readable_file"),
        ("artifacts_api", "viewer_artifact"),
        ("grid_read", "open_grid"),
        ("search_sources", "load_viewer"),
        ("config_common", "_require_active"),
        ("notifications_api", "_me"),
    ):
        assert _uses_viewer_access(mod, fn, func_calls, mod_imports), (
            f"Shared wrapper {mod}.{fn} no longer delegates to viewer_access!"
        )

    violations: list[str] = []
    for full_path, route in sorted(routes, key=lambda x: (x[0], sorted(x[1].methods))):
        ep = route.endpoint
        mod = ep.__module__.split(".")[-1]
        fn = ep.__name__
        sig = inspect.signature(ep)
        params = set(sig.parameters.keys())
        body_fields: set[str] = set()
        g = inspect.getmodule(ep).__dict__ if inspect.getmodule(ep) else {}
        for p in sig.parameters.values():
            ann = p.annotation
            if isinstance(ann, str):
                ann = g.get(ann, ann)
            if hasattr(ann, "model_fields"):
                body_fields |= set(ann.model_fields.keys())
        all_fields = params | body_fields
        vfields = sorted(all_fields & VIEWER_PARAM_NAMES)
        is_room_path = any(marker in full_path for marker in ROOM_CONTENT_PATH_MARKERS)
        if not vfields and not is_room_path:
            continue

        if _uses_viewer_access(mod, fn, func_calls, mod_imports):
            continue

        for method in sorted(route.methods):
            if (method, full_path) not in EXEMPT_ROUTES:
                violations.append(f"{method} {full_path} ({mod}.{fn}, fields={vfields})")

    assert not violations, (
        "Endpoints exposing room content or taking a viewer/actor parameter must call session_svc.viewer_access:\n- "
        + "\n- ".join(violations)
    )


def test_guard_catches_unprotected_synthetic_handler():
    """Self-test: verify the AST call-graph guard rejects a new handler that skips viewer_access."""
    func_calls = {("synthetic_api", "get_secret_notes"): {"execute", "fetchall"}}
    mod_imports = {"synthetic_api": {}}
    assert not _uses_viewer_access("synthetic_api", "get_secret_notes", func_calls, mod_imports)

    func_calls_ok = {("synthetic_api", "get_secret_notes"): {"room_scope", "execute"}}
    mod_imports_ok = {"synthetic_api": {"room_scope": ("viewer_access", "room_scope")}}
    assert "room_scope" in _uses_viewer_access("synthetic_api", "get_secret_notes", func_calls_ok, mod_imports_ok)
