from __future__ import annotations

from typing import Any

from session_svc.access.permissions import permission_scopes
from session_svc.approvals.tool_approvals.defaults import TOOL_REQUIRED_PERMISSIONS
from session_svc.features.evaluation import is_feature_enabled
from session_svc.tasks.creation.new_task import NewTask
from session_svc.tasks.creation.room_connectors import connector_servers_for_room


def agent_scope(
    conn,
    new: NewTask,
    definition,
    requester: dict[str, Any],
    space: dict[str, Any],
    config: dict[str, Any],
) -> set[str]:
    """The agent's own tools, the room's custom connectors for the lead, and admin tools the person holds."""
    scope = set(definition["tools"])
    if new.agent_role == "lead" and is_feature_enabled(
        conn, "custom_connectors", new.requested_by, space_id=new.space_id
    ):
        scope |= {f"{server}.*" for server in connector_servers_for_room(conn, space, config)}
    for namespace in ("admin", "compliance"):
        scope = _with_permitted_tools(conn, scope, namespace, requester, space)
    return scope


def _with_permitted_tools(
    conn, scope: set[str], namespace: str, requester: dict[str, Any], space: dict[str, Any]
) -> set[str]:
    wildcard = f"{namespace}.*"
    tools = {tool for tool in TOOL_REQUIRED_PERMISSIONS if tool.startswith(f"{namespace}.")}
    wanted = [tool for tool in TOOL_REQUIRED_PERMISSIONS if tool in tools and {tool, wildcard} & scope]
    others = scope - tools - {wildcard}
    if requester.get("is_service") or space["kind"] != "personal":
        return others
    return others | {
        tool
        for tool in wanted
        if any(
            permission_scopes(conn, requester["principal_id"], permission)
            for permission in TOOL_REQUIRED_PERMISSIONS[tool]
        )
    }
