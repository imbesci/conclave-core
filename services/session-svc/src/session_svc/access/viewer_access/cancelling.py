from __future__ import annotations

from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.messages import visible_task
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def cancel_member_work_in_space(conn, space_id: str, principal_id: str) -> list[str]:
    """Cancel queued launches, running tasks, and pending approvals for a member who left or lost access.

    Lock order matches the rest of the service: ``agent_launch`` -> ``task`` -> ``approval``.
    Used uniformly across voluntary leaves, member removal, expired/revoked wall-crossings, entitlement/barrier
    rescoping, and admission-policy narrowing so every access loss has the exact same effect.
    """
    from session_svc.live.hub.live_hub import hub

    cancelled_launches = conn.execute(
        """update agent_launch set status = 'cancelled'
           where space_id = %s and requested_by = %s and status in ('queued', 'claimed', 'started')
           returning purpose, purpose_ref""",
        (space_id, principal_id),
    ).fetchall()
    wf_run_ids = [
        r["purpose_ref"] for r in cancelled_launches if r["purpose"] == "workflow" and r.get("purpose_ref")
    ]
    if wf_run_ids:
        conn.execute(
            "update workflow_run set status = 'cancelled', completed_at = now() where run_id = any(%s) and status in ('queued', 'running')",
            (wf_run_ids,),
        )
    cancelled = conn.execute(
        """update task set status = 'cancelled', ended_at = now()
           where space_id = %s and status = 'running'
             and (
               requested_by = %s
               or root_task_id in (
                 select task_id from task where space_id = %s and requested_by = %s
               )
             )
           returning task_id, root_task_id, epoch""",
        (space_id, principal_id, space_id, principal_id),
    ).fetchall()
    cancelled_ids = [r["task_id"] for r in cancelled]
    conn.execute(
        """update approval a set status = 'cancelled', decided_at = now()
           from task t
           where a.task_id = t.task_id
             and t.space_id = %s
             and a.status = 'pending'
             and (a.approver = %s or t.requested_by = %s or a.task_id = any(%s))""",
        (space_id, principal_id, principal_id, cancelled_ids),
    )
    for root_tid, ep in {(r["root_task_id"], r["epoch"]) for r in cancelled}:
        hub.clear_task(space_id, root_tid, ep, terminal=True, conn=conn)
    return cancelled_ids


def approval_still_authorized_to_send(conn, approval: dict) -> tuple[bool, str]:
    """Re-verify live room membership, epoch validity, and approver authority right before sending."""
    from session_svc.spaces.epochs import epoch_info

    task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    if not task:
        return False, "blocked: this was not approved"
    expire_wall_crossings(conn, space_id=task["space_id"])
    task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    if not task or task["status"] == "cancelled":
        return False, "blocked: task was cancelled"
    ep = epoch_info(conn, task["space_id"], task["epoch"])
    if ep and ep.get("end_reason") == "revocation":
        return False, "blocked: access to this room was revoked"
    approver_row = conn.execute(
        "select active, is_service from principal where principal_id = %s",
        (approval["approver"],),
    ).fetchone()
    if approver_row and approver_row.get("is_service"):
        from conclave_policy import authorize_tool

        if task.get("purpose") != "workflow":
            return False, "blocked: service run cannot send without workflow authorization"
        auth_by = approval.get("authorized_by")
        if not auth_by:
            return False, "blocked: missing human authorizer for service workflow"
        try:
            auth_person = require_active_principal(conn, str(auth_by))
        except HTTPException:
            return False, "blocked: authorizing approver account is inactive"
        if not authorize_tool(auth_person, approval["tool"], writes=True):
            return False, "blocked: authorizing approver no longer has action permission"
    else:
        try:
            visible_task(conn, task["task_id"], approval["approver"])
        except HTTPException:
            return False, "blocked: requester no longer has access to this room"
    for st in approval.get("stages") or []:
        if not isinstance(st, dict) or st.get("status") != "approved":
            continue
        decider = st.get("decided_by")
        if not decider:
            continue
        role = st.get("role", "requester")
        if role in ("requester", "peer", "space_member"):
            try:
                visible_task(conn, task["task_id"], str(decider))
            except HTTPException:
                return False, "blocked: an approver no longer has access to this room"
        elif role == "compliance":
            if not can(conn, str(decider), "approvals.compliance"):
                return False, "blocked: compliance approver is no longer active"
        elif role == "division_admin":
            try:
                require_active_principal(conn, str(decider))
            except HTTPException:
                return False, "blocked: approver account is inactive"
            if not can(conn, str(decider), "approvals.division", str(st.get("division_id") or "*")):
                return False, "blocked: approver no longer holds division_admin authority"
    return True, ""
