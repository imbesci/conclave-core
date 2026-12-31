from __future__ import annotations

import inspect

from tests.access.guard.exempt_routes import EXEMPT_ROUTES
from tests.access.guard.helpers import (
    CENTRAL_ROLE_HELPERS,
    VIEWER_ACCESS_FUNCTIONS,
    _build_call_graph,
    _collect_routes,
    _is_viewer_access,
    _uses_viewer_access,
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


def test_guard_reads_the_whole_service():
    func_calls, mod_imports = _build_call_graph()
    names = {name for mod, name in func_calls if _is_viewer_access(mod)}
    assert VIEWER_ACCESS_FUNCTIONS <= names
    assert CENTRAL_ROLE_HELPERS <= set(func_calls)
    assert len(mod_imports) > 400


def test_every_viewer_and_room_route_uses_shared_viewer_access_helper(apps):
    """Fail if any new viewer-facing or room-content endpoint bypasses session_svc.access.viewer_access."""
    from session_svc.app import app

    func_calls, mod_imports = _build_call_graph()
    routes = _collect_routes(app)
    assert len(routes) > 200, f"Expected full session_svc route table, found only {len(routes)}"

    for mod, fn in (
        ("files.text.storage", "readable_file"),
        ("documents.artifacts.versions", "viewer_artifact"),
        ("grids.reading", "open_grid"),
        ("search.sources.viewer", "load_viewer"),
        ("config.roles", "_require_active"),
        ("notifications.access", "_me"),
    ):
        assert _uses_viewer_access(mod, fn, func_calls, mod_imports), (
            f"Shared wrapper {mod}.{fn} no longer delegates to viewer_access!"
        )

    violations: list[str] = []
    for full_path, route in sorted(routes, key=lambda x: (x[0], sorted(x[1].methods))):
        ep = route.endpoint
        mod = ep.__module__.removeprefix("session_svc.")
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
        "Endpoints exposing room content or taking a viewer/actor parameter must call session_svc.access.viewer_access:\n- "
        + "\n- ".join(violations)
    )


def test_guard_catches_unprotected_synthetic_handler():
    """Self-test: verify the AST call-graph guard rejects a new handler that skips viewer_access."""
    func_calls = {("synthetic_api", "get_secret_notes"): {"execute", "fetchall"}}
    mod_imports = {"synthetic_api": {}}
    assert not _uses_viewer_access("synthetic_api", "get_secret_notes", func_calls, mod_imports)

    func_calls_ok = {("synthetic_api", "get_secret_notes"): {"room_scope", "execute"}}
    mod_imports_ok = {"synthetic_api": {"room_scope": ("access.viewer_access.rooms", "room_scope")}}
    assert "room_scope" in _uses_viewer_access(
        "synthetic_api", "get_secret_notes", func_calls_ok, mod_imports_ok
    )
