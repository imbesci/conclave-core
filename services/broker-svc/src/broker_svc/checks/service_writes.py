from __future__ import annotations

from typing import Any

from conclave_contracts import tool_matches
from conclave_policy import authorize_tool

from broker_svc.task_context import TaskContext, WorkflowRun
from broker_svc.tool_call import ToolCall


def service_may_write(conn, call: ToolCall, context: TaskContext, workflow: WorkflowRun | None) -> bool:
    """Whether a workflow's service account may make this write: a person approved it, or it needs no approval."""
    if not context.requester.get("is_service") or not call.writes or workflow is None:
        return False
    if workflow.write_policy not in ("propose_writes", "auto_internal"):
        return False
    approval = _find_approval(conn, call, context.task)
    if approval:
        return _approval_still_stands(conn, call, context.task, approval)
    return (
        not call.request.approval_id
        and not call.needs_approval
        and workflow.write_policy == "auto_internal"
        and not workflow.untrusted_trigger
        and _is_internal(call)
        and not _has_read_untrusted(conn, context.task)
        and not _policy_requires_approval(conn, call, context.space)
    )


def _is_internal(call: ToolCall) -> bool:
    return (
        call.server != "actions"
        and call.connector is not None
        and call.connector.get("auth_type") == "broker_jwt"
    )


def _find_approval(conn, call: ToolCall, task: dict[str, Any]) -> dict[str, Any] | None:
    if call.request.approval_id:
        return conn.execute(
            """select approval_id, authorized_by, stages from approval
               where approval_id = %s and task_id = %s and tool = %s
                 and status = 'approved' and authorized_by is not null""",
            (call.request.approval_id, task["task_id"], call.tool),
        ).fetchone()
    is_pending = conn.execute(
        "select 1 from approval where task_id = %s and tool = %s and status = 'pending' limit 1",
        (task["task_id"], call.tool),
    ).fetchone()
    if is_pending:
        return None
    return conn.execute(
        """select approval_id, authorized_by, stages from approval
           where task_id = %s and tool = %s and status = 'approved' and authorized_by is not null
           order by decided_at desc limit 1""",
        (task["task_id"], call.tool),
    ).fetchone()


def _approval_still_stands(conn, call: ToolCall, task: dict[str, Any], approval: dict[str, Any]) -> bool:
    """Whether the people who approved could still do so now."""
    authorizer = conn.execute(
        "select * from principal where principal_id = %s",
        (approval["authorized_by"],),
    ).fetchone()
    if (
        not authorizer
        or not authorizer.get("active", True)
        or authorizer.get("is_service")
        or not authorize_tool(authorizer, call.tool, writes=True)
    ):
        return False
    return all(
        _decider_still_qualifies(conn, task, stage)
        for stage in approval.get("stages") or []
        if isinstance(stage, dict) and stage.get("status") == "approved" and stage.get("decided_by")
    )


def _decider_still_qualifies(conn, task: dict[str, Any], stage: dict[str, Any]) -> bool:
    decider = stage["decided_by"]
    person = conn.execute(
        "select active, is_service from principal where principal_id = %s",
        (decider,),
    ).fetchone()
    if not person or not person.get("active", True) or person.get("is_service"):
        return False
    role, division_id = stage.get("role", "requester"), str(stage.get("division_id") or "*")
    if role in ("space_member", "peer"):
        held = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (task["space_id"], decider),
        )
    elif role == "division_admin":
        held = conn.execute(
            """select 1 from principal_permission where principal_id = %s
               and permission = 'approvals.division' and scope_id in ('*', %s) limit 1""",
            (decider, division_id),
        )
    elif role == "access_role":
        held = conn.execute(
            """select 1 from role_holder where principal_id = %s and role_id = %s
               and scope_id in ('*', %s) limit 1""",
            (decider, stage.get("role_id"), division_id),
        )
    elif role == "compliance":
        held = conn.execute(
            """select 1 from principal_permission where principal_id = %s
               and permission = 'approvals.compliance' limit 1""",
            (decider,),
        )
    else:
        return True
    return held.fetchone() is not None


def _has_read_untrusted(conn, task: dict[str, Any]) -> bool:
    row = conn.execute(
        """select exists (
             select 1 from read_log
             where root_task_id = %s
               and (server not in ('memory', 'prompt') or coalesce((evidence->>'untrusted')::boolean, false) = true)
           ) as u""",
        (task["root_task_id"],),
    ).fetchone()
    return bool(row and row["u"])


def _policy_requires_approval(conn, call: ToolCall, space: dict[str, Any]) -> bool:
    policies = conn.execute(
        "select tool_pattern, space_kind, space_id, division_id, require_when_untrusted_only from approval_policy where enabled = true"
    ).fetchall()
    return any(
        tool_matches(policy["tool_pattern"], call.tool)
        and (not policy["space_kind"] or policy["space_kind"] == space["kind"])
        and (not policy["space_id"] or policy["space_id"] == space["space_id"])
        and (not policy["division_id"] or policy["division_id"] == space.get("division_id"))
        and not policy["require_when_untrusted_only"]
        for policy in policies
    )
