from __future__ import annotations

import json
from typing import Any

from conclave_policy import barrier_conflicts
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.approvals.confirmations import (
    IN_ROOM,
    about_elsewhere,
    confirmation_blocked,
    new_stages,
    role_step_blocked,
    stage_key,
    stage_spec,
)


def ensure_approval_satisfies_stages(
    conn,
    row: dict,
    *,
    required_stages: list[dict[str, Any]],
    policy_id: str | None,
    summary_doc: dict[str, Any],
) -> dict:
    """Upgrade an existing pending or approved approval row if newly matched policies require additional stages.

    Prevents a stale 1-stage approval from being reused after reading restricted labels or activating a stricter
    multi-stage Compliance/Platform/Division policy (H4).
    """
    if row["status"] in ("declined", "cancelled", "expired") or not required_stages:
        return row
    cur_stages: list[dict[str, Any]] = list(row.get("stages") or [])
    was_auto = bool((row.get("summary") or {}).get("auto_approved_unpromoted"))
    if not cur_stages:
        human_approved = row["status"] == "approved" and not was_auto
        cur_stages = [
            {
                "stage": 1,
                "role": "requester",
                "status": "approved" if human_approved else "pending",
                "decided_by": row["approver"] if human_approved else None,
                "decided_at": row["decided_at"].isoformat()
                if (human_approved and row.get("decided_at"))
                else None,
            }
        ]

    existing_keys = {stage_key(s) for s in cur_stages}
    missing = {stage_key(st): st for st in required_stages if stage_key(st) not in existing_keys}
    if not missing and not (was_auto and row["status"] == "approved"):
        return row
    if missing:
        cur_stages += new_stages(conn, list(missing.values()), after=len(cur_stages))

    first_pending = next(
        (i for i, s in enumerate(cur_stages) if s.get("status") != "approved"),
        len(cur_stages),
    )
    new_status = "pending" if first_pending < len(cur_stages) else "approved"
    merged_summary = {**dict(row.get("summary") or {}), **summary_doc, "stages": cur_stages}
    if new_status == "pending":
        merged_summary.pop("auto_approved_unpromoted", None)
    return conn.execute(
        """
        update approval
        set status = %s,
            stages = %s,
            current_stage = %s,
            decided_at = case when %s = 'pending' then null else decided_at end,
            policy_id = coalesce(%s, policy_id),
            summary = %s
        where approval_id = %s
        returning *
        """,
        (
            new_status,
            json.dumps(cur_stages),
            first_pending,
            new_status,
            policy_id,
            json.dumps(merged_summary, default=str),
            row["approval_id"],
        ),
    ).fetchone()


def rewrite_stages_for_service_workflow(
    stages: list[dict[str, Any]],
    space: dict,
    wf: dict,
    *,
    require_human_stage: bool = False,
) -> list[dict[str, Any]]:
    """Replace any unactionable ``requester`` stage on a service-principal workflow with a real human stage.

    Guarantees (M6):
    - Multi-stage separation of duties is preserved: rewriting ``requester`` never collapses a 2-stage
      ``[requester, division_admin]`` policy into 1 stage.
    - Every write approval always has an action-authorizing human stage (``division_admin`` or ``space_member``)
      ahead of ``compliance`` so ``authorized_by`` is always stamped.
    """
    mode = wf.get("approver_mode") or "division_admin"
    div_id = space.get("division_id") or "*"
    primary: dict[str, Any] = (
        {"role": "space_member"}
        if mode == "space_member"
        else {"role": "division_admin", "division_id": div_id}
    )
    alt: dict[str, Any] = (
        {"role": "division_admin", "division_id": div_id}
        if mode == "space_member"
        else {"role": "space_member"}
    )
    has_explicit_div = any(
        str(st.get("role") or "") == "division_admin" and str(st.get("division_id") or "*") == div_id
        for st in stages
    )
    has_explicit_member = any(str(st.get("role") or "") in ("space_member", "peer") for st in stages)

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for st in stages:
        role = str(st.get("role") or "requester")
        if role == "requester":
            if (primary["role"] == "division_admin" and has_explicit_div and not has_explicit_member) or (
                primary["role"] == "space_member" and has_explicit_member and not has_explicit_div
            ):
                cand = alt
            else:
                cand = primary
        else:
            cand = dict(st)
        if stage_key(cand) not in seen:
            seen.add(stage_key(cand))
            out.append(stage_spec(cand))

    has_action_stage = any(
        s["role"] in ("space_member", "division_admin", "peer", "access_role") for s in out
    )
    if require_human_stage and not has_action_stage:
        out.insert(0, primary)
    return out


def can_decide_approval_stage(conn, approval: dict, principal_id: str) -> tuple[bool, str | None]:
    """Check whether ``principal_id`` may decide the current stage of ``approval`` (enforcing separation of duties)."""
    from session_svc.access.viewer_access.messages import visible_task

    p = conn.execute(
        "select active, is_service, can_act, barrier from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not p or not p.get("active", True) or p.get("is_service"):
        return False, "account is inactive"
    task_row = conn.execute(
        """select t.requested_by, t.space_id, pr.is_service as req_is_service, s.barriers as space_barriers
           from task t
           join principal pr on pr.principal_id = t.requested_by
           join space s on s.space_id = t.space_id
           where t.task_id = %s""",
        (approval["task_id"],),
    ).fetchone()
    is_service_task = bool(task_row and task_row.get("req_is_service"))
    stages = approval.get("stages") or []
    idx = int(approval.get("current_stage") or 0)
    if not stages:
        if approval["approver"] != principal_id:
            return False, "only the person who asked can approve this"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "requester no longer has access to this space"
        return True, None
    if idx >= len(stages):
        return False, "approval already finalized"
    stage = stages[idx]
    prior_deciders = {s.get("decided_by") for s in stages[:idx] if s.get("decided_by")}
    role = stage.get("role", "requester")
    if role == "requester":
        if approval["approver"] != principal_id:
            return False, "stage requires the task requester's approval"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "requester no longer has access to this space"
        return True, None
    if principal_id in prior_deciders or principal_id == approval["approver"]:
        return (
            False,
            "separation of duties: second-stage approver must differ from requester and prior approvers",
        )
    if role in IN_ROOM and about_elsewhere(approval):
        return False, "this isn't about this space, so its members can't decide it"
    if role != "access_role" and (blocked := confirmation_blocked(conn, approval, principal_id)):
        return False, blocked
    if role == "space_member":
        if not p.get("can_act", False):
            return False, "your account does not have permission to authorize actions"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "stage requires approval from a current member of this space"
        return True, None
    if role == "peer":
        if is_service_task and not p.get("can_act", False):
            return False, "your account does not have permission to authorize actions"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "stage requires 4-eyes approval from another member of this space"
        return True, None
    if role == "access_role":
        if is_service_task and not approval.get("authorized_by") and not p.get("can_act", False):
            return False, "your account does not have permission to authorize actions"
        blocked = role_step_blocked(conn, approval, stage, principal_id)
        return blocked is None, blocked
    if role == "compliance":
        if not can(conn, principal_id, "approvals.compliance"):
            return False, "stage requires Compliance officer authority"
        return True, None
    if role == "division_admin":
        div = str(stage.get("division_id") or "*")
        if not can(conn, principal_id, "approvals.division", div):
            return False, f"stage requires division_admin authority for {div}"
        if is_service_task:
            if not approval.get("authorized_by") and not p.get("can_act", False):
                return False, "your account does not have permission to authorize actions"
            from conclave_policy import barriers_of, has_barrier_conflict

            p_barriers = barriers_of(conn, principal_id)
            sp_barriers = [str(b).strip().lower() for b in (task_row.get("space_barriers") or []) if b]
            if has_barrier_conflict(p_barriers, sp_barriers, barrier_conflicts(conn)):
                return False, "ethical barrier conflict prevents deciding this approval"
        return True, None
    return False, f"unknown approval stage role {role!r}"
