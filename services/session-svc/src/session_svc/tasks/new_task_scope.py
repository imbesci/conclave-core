from __future__ import annotations

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from fastapi import HTTPException

from session_svc.automation.scheduler.principals import service_principal_id
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.connector_urls import connector_permits_space
from session_svc.config.platform_settings import latest_platform_config
from session_svc.messages.threads import require_thread
from session_svc.spaces.epochs import epoch_info, members
from session_svc.tasks.spend import require_budget

_INTERNAL_READ_SERVERS = frozenset(
    {
        "store1",
        "docs",
        "crm",
        "actions",
        "sandbox",
        "conclave",
        "monitors",
        "event_bus",
        "room_files",
        "memory",
        "history",
        "artifacts",
        "diagrams",
        "scenarios",
        "grids",
        "skills",
        "workflow_state",
        "digest",
        "events",
        "prompt",
        "steer",
        "question_sets",
        "calculators",
        "workflows",
        "playbooks",
        "diffs",
        "comments",
        "reviews",
        "verification",
        "signoff",
        "file_sources",
        "notifications",
        "admin",
        "compliance",
    }
)


def _check_service_requester(
    conn, space_id: str | None, requested_by: str | None, allow_service_requester: bool, requester, space
) -> None:
    if requester.get("is_service"):
        if not allow_service_requester:
            raise HTTPException(403, "service principals may only be triggered via scheduled playbooks")
        holds_role = conn.execute(
            "select 1 from principal_role where principal_id = %s limit 1", (requested_by,)
        ).fetchone()
        if requester.get("can_act") or holds_role:
            raise HTTPException(403, "service principal violates read-only invariants")
        has_groups = conn.execute(
            "select 1 from principal_group where principal_id = %s limit 1", (requested_by,)
        ).fetchone()
        if has_groups:
            raise HTTPException(403, "service principal cannot hold IdP groups")
        if space["kind"] != "division" or requested_by != service_principal_id(space_id):
            raise HTTPException(403, "service principal does not match target division space")
    elif requested_by not in members(conn, space_id):
        raise HTTPException(403, "requester is not in this space")


def _task_scope(
    conn,
    agent_role: str,
    space_id: str | None,
    requested_by: str | None,
    thread_root_id: str | None,
    purpose: str,
    definition,
    requester,
    space,
):
    pc = latest_platform_config(conn)
    cap = int(pc["max_concurrent_tasks_per_room"])
    if space.get("division_id"):
        div = conn.execute(
            "select max_concurrent_tasks_per_room from division where division_id = %s",
            (space["division_id"],),
        ).fetchone()
        if div:
            cap = min(cap, int(div["max_concurrent_tasks_per_room"]))
    active_count = conn.execute(
        """select count(*)::int as n from task
               where space_id = %s and parent_task_id is null and status = 'running' and purpose = 'chat'""",
        (space_id,),
    ).fetchone()["n"]
    if purpose == "chat" and active_count >= cap:
        raise HTTPException(429, f"room concurrency limit ({cap} running tasks) reached")
    if thread_root_id:
        require_thread(conn, space, thread_root_id, None if requester.get("is_service") else requested_by)
    require_budget(conn, space.get("division_id"))
    epoch = space["current_epoch"]
    scope_set = set(definition["tools"])
    from session_svc.features.evaluation import is_feature_enabled

    if agent_role == "lead" and is_feature_enabled(
        conn, "custom_connectors", requested_by, space_id=space_id
    ):
        disabled_servers = set(pc.get("disabled_servers") or [])
        div_id = space.get("division_id")
        div_ceiling: list[str] = []
        if div_id:
            div_row = conn.execute(
                "select enabled_tools from division where division_id = %s", (div_id,)
            ).fetchone()
            if div_row and div_row["enabled_tools"]:
                div_ceiling = list(div_row["enabled_tools"])
        for cc in conn.execute(
            "select * from connector_config where enabled = true and url <> ''"
        ).fetchall():
            sid = cc["server_id"]
            if sid in _BUILTIN_MCP_SERVERS or sid in disabled_servers:
                continue
            if not connector_permits_space(cc, space_id, div_id):
                continue
            if div_ceiling and not any(
                p == f"{sid}.*" or p == "*" or p.startswith(f"{sid}.") for p in div_ceiling
            ):
                continue
            if (
                cc.get("auth_type") != "user_oauth"
                and not cc.get("label_groups")
                and not cc.get("is_public_data")
            ):
                continue
            if cc.get("label_groups"):
                conn_lid = intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))
                ep_now = epoch_info(conn, space_id, epoch)
                if not ep_now or not label_set_readable([conn_lid], set(ep_now["permitted_label_ids"])):
                    continue
            if cc.get("auth_type") == "user_oauth":
                if space["kind"] == "division":
                    continue
                if space["kind"] == "private":
                    active_m_cnt = conn.execute(
                        """select count(*)::int as n from space_member m join principal p using (principal_id)
                               where m.space_id = %s and p.active and not p.is_service""",
                        (space_id,),
                    ).fetchone()["n"]
                    if active_m_cnt > 1 and (
                        not cc.get("allow_shared_room_reads")
                        or cc.get("access_mode") != "read_only"
                        or not (cc.get("read_only_tools") or [])
                    ):
                        continue
            scope_set.add(f"{sid}.*")
    from session_svc.access.permissions import permission_scopes
    from session_svc.approvals.tool_approvals.defaults import TOOL_REQUIRED_PERMISSIONS

    for op_ns in ("admin", "compliance"):
        wild = f"{op_ns}.*"
        had_wild = wild in scope_set
        scope_set.discard(wild)
        for op_tool, req_perms in TOOL_REQUIRED_PERMISSIONS.items():
            if not op_tool.startswith(f"{op_ns}."):
                continue
            was_requested = had_wild or (op_tool in scope_set)
            scope_set.discard(op_tool)
            if not was_requested:
                continue
            if requester.get("is_service") or space["kind"] != "personal":
                continue
            if any(permission_scopes(conn, requested_by, p) for p in req_perms):
                scope_set.add(op_tool)
    return epoch, scope_set
