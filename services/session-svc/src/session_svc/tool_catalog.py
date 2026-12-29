"""Every tool an agent can have, by name, so admins pick tools from a list and a mistyped name is refused.

The built-in tools live in other services (``conclave-data``, ``conclave-sandbox``, ``conclave-agents``), so their names are
written down here: a tool added there is added here too, or a division can allow it only as part of its whole server.
Tools this service answers itself come from ``agent_tools_manifest.json``, and a connector's from its last sync.
"""

from __future__ import annotations

from typing import Any

from conclave_contracts import server_of_tool
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from .agent_tools_api import AGENT_TOOLS_MANIFEST
from .permissions import permission_scopes
from .viewer_access import require_active_principal

# server -> what an admin calls it, what it is for, {tool: its name in words}
_BUILT_IN: dict[str, tuple[str, str, dict[str, str]]] = {
    "store1": ("Data warehouse", "The firm's structured data", {
        "search": "Search records", "get": "Read a record", "aggregate": "Add up a field", "query": "Answer from figures",
        "export": "Export records",
    }),
    "docs": ("Research library", "Research reports and credit memos", {
        "search": "Search documents", "read": "Read a document", "export": "Export documents",
    }),
    "crm": ("Client notes", "Calls and meetings with clients", {"search": "Search notes", "get": "Read a note"}),
    "room_files": ("Room files", "Files people add to a room", {"search": "Search files", "read": "Read a file"}),
    "artifacts": ("Documents agents make", "Reports and files saved in a room", {
        "read": "Read", "create": "Create", "revise": "Revise",
    }),
    "scenarios": ("Calculators", "Scenario calculators, shared and in a room", {}),
    "grids": ("Review grids", "The same questions asked of many files", {}),
    "diagrams": ("Diagrams", "Shared drawings in a room", {}),
    "monitors": ("Monitors", "Checks that run on a timer", {}),
    "skills": ("Skills", "The firm's written instructions for a task", {"load": "Use a skill"}),
    "memory": ("Memory", "Notes kept from earlier work", {"read": "Read memory"}),
    "conclave": ("Across rooms", "Search a person's rooms, and start or copy work there", {
        "find_work": "Search your rooms", "needs_me": "Check what needs you", "start_session": "Start a session",
        "copy_to_room": "Copy to another room", "create_grid": "Set up a review grid",
        "post_to_room": "Post to another room", "save_draft": "Save a draft",
    }),
    "sandbox": ("Python and Office", "Runs code and makes Office files, shut off from the internet", {
        "acquire": "Start the sandbox", "load_data": "Load data", "seed_from_parent": "Take files from the lead",
        "copy_from_subagent": "Take files from a helper", "exec": "Run a command", "python": "Run Python",
        "job_status": "Check a background job", "write_file": "Write a file", "read_file": "Read a file",
        "list_files": "List files", "export": "Export a file", "snapshot": "Save the whole folder",
        "office_inspect": "Inspect an Office file", "office_export_html": "Extract an Office file's content",
        "office_create": "Create an Office file", "office_mutate": "Edit an Office file",
        "render_deliverable": "Make a finished deliverable", "reset": "Start fresh", "release": "Shut down",
    }),
    "actions": ("Outgoing actions", "What leaves Conclave", {"email_send": "Send an email"}),
}
# Part of a workflow's own running. A division's tool list doesn't apply to them (see ``conclave_policy.walls``).
_NOT_OFFERED = frozenset({"workflow_state", "digest", "events"})

_CHOOSES_TOOLS = (
    "divisions.settings", "divisions.manage", "safety.pause", "connectors.manage", "models.manage",
    "policies.division", "policies.platform", "policies.compliance",
)


def _in_words(leaf: str) -> str:
    return leaf.replace("_", " ").replace("-", " ").strip().capitalize()


def _built_in_tools() -> dict[str, dict[str, str]]:
    tools = {server: dict(names) for server, (_, _, names) in _BUILT_IN.items()}
    for t in AGENT_TOOLS_MANIFEST:
        server = server_of_tool(t["name"])
        if server not in _NOT_OFFERED:
            leaf = t["name"].split(".", 1)[1]
            tools.setdefault(server, {}).setdefault(leaf, _in_words(leaf))
    return tools


def tool_catalog(conn) -> list[dict[str, Any]]:
    """Every tool server with its tools: the built-in ones in the order above, then the firm's connectors by name."""
    out = []
    for server, tools in _built_in_tools().items():
        label, about, _ = _BUILT_IN.get(server, (_in_words(server), "", {}))
        out.append({
            "server_id": server, "label": label, "about": about, "built_in": True,
            "tools": [{"name": f"{server}.{leaf}", "label": words} for leaf, words in tools.items()],
        })
    known = {s["server_id"] for s in out}
    for c in conn.execute(
        "select server_id, display_name, description, catalog_tools from connector_config order by display_name, server_id"
    ).fetchall():
        if c["server_id"] in known:
            continue
        out.append({
            "server_id": c["server_id"], "label": c["display_name"] or c["server_id"], "about": c["description"],
            "built_in": False,
            "tools": [
                {"name": f"{c['server_id']}.{t['name']}", "label": _in_words(str(t["name"]))}
                for t in c["catalog_tools"] or [] if t.get("name")
            ],
        })
    return out


def unknown_tools(conn, patterns: list[str]) -> list[str]:
    """Which of these name no tool and no whole server (``docs.*``)."""
    known = {n for s in tool_catalog(conn) for n in (f"{s['server_id']}.*", *(t["name"] for t in s["tools"]))}
    return [p for p in patterns if p not in known]


def build_tool_catalog_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/tool-catalog")
    def list_tools(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """For anybody who chooses tools somewhere in Admin: names only, no addresses or secrets."""
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            if not any(permission_scopes(conn, viewer, p) for p in _CHOOSES_TOOLS):
                raise HTTPException(403, "you need a permission to choose tools")
            return tool_catalog(conn)

    return router
