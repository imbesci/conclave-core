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

from session_svc.access.permissions import permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.agents.agent_tools_api import AGENT_TOOLS_MANIFEST

_BUILT_IN: dict[str, tuple[str, str, dict[str, str]]] = {
    "store1": (
        "Data warehouse",
        "The firm's structured data",
        {
            "search": "Search records",
            "get": "Read a record",
            "aggregate": "Add up a field",
            "query": "Answer from figures",
            "export": "Export records",
        },
    ),
    "docs": (
        "Research library",
        "Research reports and credit memos",
        {
            "search": "Search documents",
            "read": "Read a document",
            "export": "Export documents",
            "publish": "Publish a document to the library",
        },
    ),
    "crm": (
        "Client notes",
        "Calls and meetings with clients",
        {
            "search": "Search notes",
            "get": "Read a note",
            "create_note": "Create a client note",
        },
    ),
    "room_files": (
        "Room files",
        "Files people add to a room",
        {"search": "Search files", "read": "Read a file"},
    ),
    "artifacts": (
        "Documents agents make",
        "Reports and files saved in a room",
        {
            "list": "List artifacts",
            "read": "Read",
            "create": "Create",
            "revise": "Revise",
        },
    ),
    "scenarios": ("Calculators", "Scenario calculators, shared and in a room", {}),
    "calculators": (
        "Calculator library",
        "Save personal calculators and propose shared library promotions",
        {},
    ),
    "grids": ("Review grids", "The same questions asked of many files", {}),
    "question_sets": ("Question sets", "Reusable review-grid question templates", {}),
    "diagrams": ("Diagrams", "Shared drawings in a room", {}),
    "pages": (
        "Pages",
        "Web pages people open at a link",
        {"list": "List pages in this session", "publish": "Publish a page", "read": "Read a page"},
    ),
    "widgets": (
        "Home widgets",
        "Live figures on a person's own Home page",
        {
            "list": "List a person's widgets",
            "add": "Add a widget to Home",
            "update": "Change a widget",
        },
    ),
    "monitors": ("Monitors", "Checks that run on a timer", {}),
    "skills": (
        "Skills",
        "The firm's written instructions for a task",
        {
            "list": "List available skills",
            "load": "Use a skill",
            "update_draft": "Edit a personal draft skill",
        },
    ),
    "workflows": ("Workflows", "Autonomous recurring and event-driven workflows", {}),
    "playbooks": ("Playbooks", "Scheduled recurring room and division playbooks", {}),
    "memory": (
        "Memory",
        "Session, personal, room, and division memories. Autonomous writes can be turned off via feature flags",
        {
            "read": "Read memory",
            "search": "Search memories",
            "list": "List pinned room notes",
            "pin": "Pin a note to room context",
            "unpin": "Remove a pinned room note",
            "remember": "Save a memory",
            "update": "Update a memory",
            "request_removal": "Request memory removal",
        },
    ),
    "diffs": ("Diffs & redlines", "Compare files and artifact versions", {}),
    "comments": ("Co-review comments", "Anchored document comments and threads", {}),
    "reviews": ("Document reviews", "Apply review comments as tracked edits", {}),
    "verification": ("Verification", "Claim-level answer and workbook auditing", {}),
    "signoff": ("Desk sign-off", "Approval and sign-off readiness checks", {}),
    "file_sources": (
        "External file sources",
        "Browse and import from SharePoint, OneDrive, and network folders",
        {},
    ),
    "notifications": (
        "Notifications",
        "Inbox read state, room muting, and brief preferences",
        {
            "list": "List notifications",
            "manage": "Manage notification state and preferences",
        },
    ),
    "history": (
        "Earlier messages",
        "What was said before in the same chat. Only the firm-wide setting turns this off",
        {
            "read": "Read earlier messages",
        },
    ),
    "conclave": (
        "Across rooms",
        "Search and manage a person's rooms, people, and cross-room work",
        {
            "find_work": "Search your rooms",
            "needs_me": "Check what needs you",
            "morning_brief": "Read morning brief",
            "list_rooms": "List accessible rooms",
            "list_people": "List colleagues",
            "list_groups": "List ACG groups and divisions",
            "list_channels": "List linked chat channels",
            "read_item": "Read an item across rooms",
            "check_invite": "Check invite eligibility",
            "start_session": "Start a session",
            "copy_to_room": "Copy to another room",
            "create_grid": "Set up a review grid",
            "post_to_room": "Post to another room",
            "save_draft": "Save a draft",
            "create_room": "Create a private room",
            "invite_member": "Invite a colleague to a room",
            "fork_room": "Fork a conversation",
            "update_room": "Rename or archive a session",
            "promote_item": "Promote a pre-join item",
        },
    ),
    "admin": ("Platform administration", "RBAC-gated operator tools (personal session only)", {}),
    "compliance": (
        "Compliance & audit",
        "RBAC-gated audit, lineage, and compliance proposals (personal session only)",
        {},
    ),
    "sandbox": (
        "Python and Office",
        "Runs code and makes Office files, shut off from the internet",
        {
            "acquire": "Start the sandbox",
            "load_data": "Load data",
            "seed_from_parent": "Take files from the main agent",
            "copy_from_subagent": "Take files from a helper",
            "exec": "Run a command",
            "python": "Run Python",
            "job_status": "Check a background job",
            "write_file": "Write a file",
            "read_file": "Read a file",
            "list_files": "List files",
            "export": "Export a file",
            "snapshot": "Save the whole folder (needs Export a file)",
            "office_inspect": "Inspect an Office file (needs Load data for a room's file)",
            "office_preview_slides": "Preview PowerPoint slides visually (needs Load data for a room's file)",
            "office_export_html": "Extract an Office file's content (needs Load data for a room's file)",
            "office_slide_packs": "List corporate slide packs",
            "office_slide_pack_inspect": "Inspect a corporate slide pack",
            "office_create": "Create an Office file (needs Export a file)",
            "office_mutate": "Edit an Office file (needs Load data and Export a file)",
            "render_deliverable": "Make a finished deliverable (needs Export a file)",
            "reset": "Start fresh",
            "release": "Shut down",
        },
    ),
    "actions": (
        "Outgoing actions",
        "What leaves Conclave",
        {
            "email_send": "Send an email",
            "teams_send": "Send a Microsoft Teams message",
        },
    ),
}
_FIRM_ONLY = frozenset({"history"})
_NOT_OFFERED = frozenset({"workflow_state", "digest", "events"})

_CHOOSES_TOOLS = (
    "divisions.settings",
    "divisions.manage",
    "safety.pause",
    "connectors.manage",
    "models.manage",
    "policies.division",
    "policies.platform",
    "policies.compliance",
)


def _in_words(leaf: str) -> str:
    return leaf.replace("_", " ").replace("-", " ").strip().capitalize()


def _built_in_tools() -> dict[str, dict[str, str]]:
    tools = {server: dict(names) for server, (_, _, names) in _BUILT_IN.items()}
    for t in AGENT_TOOLS_MANIFEST:
        server, leaf = server_of_tool(t["name"]), t["name"].split(".", 1)[1]
        if server not in _NOT_OFFERED:
            tools.setdefault(server, {}).setdefault(leaf, _in_words(leaf))
    return tools


def tool_catalog(conn, only_for: list[str] | None = None) -> list[dict[str, Any]]:
    """Every tool server with its tools: the built-in ones in the order above, then the firm's connectors by name.
    ``only_for`` leaves out the connectors that nobody in these divisions can use."""
    out = []
    for server, tools in _built_in_tools().items():
        label, about, _ = _BUILT_IN.get(server, (_in_words(server), "", {}))
        out.append(
            {
                "server_id": server,
                "label": label,
                "about": about,
                "built_in": True,
                "firm_only": server in _FIRM_ONLY,
                "tools": [{"name": f"{server}.{leaf}", "label": words} for leaf, words in tools.items()],
            }
        )
    known = {s["server_id"] for s in out}
    for c in conn.execute(
        """select server_id, display_name, description, catalog_tools from connector_config
           where %(all)s or (enabled and (rollout_scope = 'global'
             or (rollout_scope = 'divisions' and allowed_divisions && %(divisions)s)
             or (rollout_scope = 'spaces' and exists (
               select 1 from space s where s.space_id = any(allowed_spaces) and s.division_id = any(%(divisions)s)))))
           order by display_name, server_id""",
        {"all": only_for is None, "divisions": only_for or []},
    ).fetchall():
        if c["server_id"] in known:
            continue
        out.append(
            {
                "server_id": c["server_id"],
                "label": c["display_name"] or c["server_id"],
                "about": c["description"],
                "built_in": False,
                "firm_only": False,
                "tools": [
                    {"name": f"{c['server_id']}.{t['name']}", "label": _in_words(str(t["name"]))}
                    for t in c["catalog_tools"] or []
                    if t.get("name")
                ],
            }
        )
    return out


def unknown_tools(conn, patterns: list[str]) -> list[str]:
    """Which of these name no tool a division can choose, and no whole server (``docs.*``)."""
    known = {
        n
        for s in tool_catalog(conn)
        if not s["firm_only"]
        for n in (f"{s['server_id']}.*", *(t["name"] for t in s["tools"]))
    }
    return [p for p in patterns if p not in known]


def build_tool_catalog_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/tool-catalog")
    def list_tools(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """For anybody who chooses tools somewhere in Admin: names only, no addresses or secrets. Somebody who chooses them
        for some divisions sees the connectors those divisions can use."""
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            scopes = {scope for p in _CHOOSES_TOOLS for scope in permission_scopes(conn, viewer, p)}
            if not scopes:
                raise HTTPException(403, "you need a permission to choose tools")
            return tool_catalog(conn, None if "*" in scopes else sorted(scopes))

    return router
