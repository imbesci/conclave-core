from __future__ import annotations

import json
from typing import Any

from conclave_contracts import CHILD_DENIED_TOOLS, server_of_tool, tool_matches
from conclave_policy import authorize_tool, check_platform_connector_policy

from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS, _RESERVED_CONNECTOR_IDS
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.playbook_access import workflow_for_task
from session_svc.config.safe_regex import compile_safe_regex

_NEVER_REPLAY_SAFE = {
    "sandbox.exec",
    "sandbox.python",
    "sandbox.write_file",
    "sandbox.export",
    "sandbox.snapshot",
    "sandbox.office_create",
    "sandbox.office_mutate",
    "sandbox.render_deliverable",
    "sandbox.release",
    "sandbox.reset",
    "sandbox.load_data",
    "sandbox.seed_from_parent",
    "sandbox.copy_from_subagent",
    "sandbox.acquire",
    "artifacts.create",
    "artifacts.revise",
    "scenarios.create",
    "scenarios.update",
    "diagrams.create",
    "diagrams.update",
    "crm.create_note",
    "docs.publish",
    "conclave.create_room",
    "conclave.invite_member",
    "conclave.fork_room",
    "conclave.update_room",
    "conclave.promote_item",
    "grids.add_columns",
    "grids.add_files",
    "grids.rerun",
    "grids.stop",
    "question_sets.save",
    "monitors.update",
    "monitors.resume",
    "monitors.check_now",
    "monitors.follow",
    "monitors.delete",
    "calculators.save_personal",
    "calculators.propose_promotion",
    "workflows.update_draft",
    "workflows.instantiate",
    "workflows.run",
    "skills.update_draft",
    "memory.pin",
    "memory.unpin",
    "comments.add",
    "comments.resolve",
    "reviews.apply_comments",
    "file_sources.import",
    "digest.mark",
    "notifications.manage",
    "admin.propose_feature_request",
    "compliance.propose_request",
}


def _effective_policy_tools(tool: str, args: dict[str, Any]) -> list[str]:
    """Expand capability-equivalent sandbox tools so policies on `sandbox.export` or `sandbox.load_data`
    cannot be bypassed via Office creation/mutation/inspection or snapshot tools (H2)."""
    tools = [tool]
    if tool == "sandbox.snapshot" or (
        tool in ("sandbox.office_create", "sandbox.office_mutate", "sandbox.render_deliverable")
        and args.get("export_artifact", True)
    ):
        tools.append("sandbox.export")
    if tool in (
        "sandbox.office_inspect",
        "sandbox.office_preview_slides",
        "sandbox.office_export_html",
        "sandbox.office_mutate",
    ) and args.get("artifact_id"):
        tools.append("sandbox.load_data")
    return tools


def is_connector_write_tool(cc: dict[str, Any] | None, server: str, tool: str) -> bool:
    """True when ``tool`` is a write/mutating call on ``server`` (respecting explicit replay_safe read lists)."""
    if server == "actions" or tool in ("crm.create_note", "docs.publish"):
        return True
    if not cc or cc.get("access_mode") != "read_write":
        return False
    leaf = tool.split(".", 1)[-1]
    safe = set(cc.get("replay_safe_tools") or [])
    return not (tool in safe or leaf in safe)


def _refuse_revoked_requester(
    conn, task: dict, tool: str, check_scope: bool, for_approval_gate: bool, is_write_connector
):
    requester = conn.execute(
        "select * from principal where principal_id = %s", (task["requested_by"],)
    ).fetchone()
    ep_row = conn.execute(
        "select end_reason from epoch where space_id = %s and epoch = %s",
        (task["space_id"], task["epoch"]),
    ).fetchone()
    if not requester or not requester.get("active", True):
        return "requester account is inactive"
    if ep_row and ep_row.get("end_reason") == "revocation":
        return "epoch ended by an entitlement change"
    if check_scope and not any(tool_matches(p, tool) for p in (task.get("scope") or [])):
        return f"{tool} is outside this agent's scope"

    wf = workflow_for_task(conn, task)
    if wf and wf.get("write_policy") == "read_only" and is_write_connector:
        return "this workflow agent is configured as read-only"

    if not authorize_tool(requester, tool, writes=is_write_connector):
        allow_service_workflow_gate = (
            for_approval_gate
            and bool(requester.get("is_service"))
            and is_write_connector
            and wf is not None
            and wf.get("write_policy") in ("propose_writes", "auto_internal")
        )
        if not allow_service_workflow_gate:
            return f"{task['requested_by']} may not use {tool}"


def check_tool_policy_allowed(
    conn,
    task: dict,
    space: dict | None,
    tool: str,
    *,
    check_scope: bool = True,
    args: dict[str, Any] | None = None,
    for_approval_gate: bool = False,
    enforce_promoted_approval: bool = True,
) -> str | None:
    """Enforce live platform/division/connector kill-switches, requester active status, epoch, scope, and Cedar.

    Returns a denial reason string if blocked, or None if the tool call is permitted by static/live policy.
    When ``for_approval_gate=True``, service-principal workflow agents with ``write_policy != 'read_only'`` are
    allowed past the static ``can_act`` check so the approval gate can enforce Tier 1 (clean internal) vs Tier 2
    (human-authorized approval card) — ``broker-svc`` independently enforces the exact same rule before minting.
    """
    if task.get("parent_task_id") is not None:
        if tool in CHILD_DENIED_TOOLS:
            return f"{tool} is not available to a delegated task"
        root = conn.execute("select status from task where task_id = %s", (task["root_task_id"],)).fetchone()
        if not root or root["status"] != "running":
            return f"the run this task belongs to is {root['status'] if root else 'gone'}"
    server = server_of_tool(tool)
    pc = latest_platform_config(conn)
    cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
    is_write_connector = is_connector_write_tool(cc, server, tool)
    eff_tools = _effective_policy_tools(tool, args or {})
    platform_denial = check_platform_connector_policy(
        conn,
        space_id=task["space_id"],
        division_id=space.get("division_id") if space else None,
        server=server,
        tool=tool,
        eff_tools=eff_tools,
        is_write_connector=is_write_connector,
        pc=pc,
        check_connector_and_division=False,
    )
    if platform_denial:
        return platform_denial
    from session_svc.features.evaluation import disabled_tools_for_task, is_feature_enabled

    feature_blocked = disabled_tools_for_task(conn, task, space)
    if any(tool_matches(p, t_name) for p in feature_blocked for t_name in eff_tools):
        return f"{tool} is disabled by feature flag policy"
    if (
        server not in _BUILTIN_MCP_SERVERS
        and server not in _RESERVED_CONNECTOR_IDS
        and not is_feature_enabled(conn, "custom_connectors", task["requested_by"], space_id=task["space_id"])
    ):
        return f"custom connector {server} is disabled by feature flag policy"

    decided = _refuse_revoked_requester(conn, task, tool, check_scope, for_approval_gate, is_write_connector)
    if decided is not None:
        return decided

    div_id = space.get("division_id") if space else None
    cd_denial = check_platform_connector_policy(
        conn,
        space_id=task["space_id"],
        division_id=div_id,
        server=server,
        tool=tool,
        eff_tools=eff_tools,
        is_write_connector=is_write_connector,
        cc=cc,
        check_platform=False,
        check_division=check_scope,
    )
    if cd_denial:
        return cd_denial
    if server not in _BUILTIN_MCP_SERVERS and args and (pc.get("export_deny_regex") or "").strip():
        try:
            serialized = json.dumps(args, sort_keys=True, default=str, ensure_ascii=False)
            if compile_safe_regex(pc["export_deny_regex"], case_sensitive=False, dot_nl=True).search(
                serialized
            ):
                return "arguments matched platform export DLP deny policy"
        except Exception:
            return "arguments blocked: malformed platform export DLP deny policy"
    if enforce_promoted_approval and not for_approval_gate:
        from session_svc.approvals.tool_approvals.verification import promoted_tool_approval_denial
        from session_svc.platform_tools.making.makers import MAKERS, ensure_actions_registered

        ensure_actions_registered()
        if tool not in MAKERS and server not in ("actions", "sandbox", "store1", "docs", "crm"):
            promo_denial = promoted_tool_approval_denial(conn, task, tool)
            if promo_denial:
                return promo_denial
    return None


def _pattern_covered(candidate: str, allowed_patterns: list[str]) -> bool:
    if not allowed_patterns:
        return True
    for p in allowed_patterns:
        if p == candidate or (p.endswith(".*") and candidate.startswith(p[:-1])):
            return True
    return False
