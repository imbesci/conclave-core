from __future__ import annotations

from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.messages import visible_task
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def pending_approval_candidates(conn, principal_id: str) -> list[dict]:
    """Return pending approval rows whose current stage could be decided by ``principal_id`` (narrowed in SQL).

    Callers still enforce ``can_decide_approval_stage`` and ``viewer_may_read_approval`` on every row.
    """
    from session_svc.access.permissions import can, permission_scopes

    div_admin_scopes = sorted(permission_scopes(conn, principal_id, "approvals.division"))
    return conn.execute(
        """
        select a.*, t.space_id, t.status as task_status,
               case when sm.principal_id is not null then s.name end as space_name
        from approval a
        join task t using (task_id)
        join space s using (space_id)
        left join space_member sm on sm.space_id = t.space_id and sm.principal_id = %(me)s
        cross join lateral (
          select coalesce(a.stages -> a.current_stage ->> 'role', 'requester') as role,
                 a.stages -> a.current_stage ->> 'role_id' as role_id,
                 coalesce(nullif(a.stages -> a.current_stage ->> 'division_id', ''), '*') as division_id
        ) st
        where a.status = 'pending' and t.status = 'running'
          and (
            (a.approver = %(me)s and st.role = 'requester')
            or (st.role in ('peer', 'space_member') and sm.principal_id is not null)
            or (st.role = 'compliance' and %(compliance)s)
            or (st.role = 'division_admin' and (st.division_id = any(%(divisions)s) or '*' = any(%(divisions)s)))
            or (st.role = 'access_role' and exists (
              select 1 from role_holder h where h.principal_id = %(me)s and h.role_id = st.role_id
                and h.scope_id in ('*', st.division_id)
            ))
          )
        order by a.created_at
        """,
        {
            "me": principal_id,
            "compliance": can(conn, principal_id, "approvals.compliance"),
            "divisions": div_admin_scopes,
        },
    ).fetchall()


def approval_has_compliance_stage(approval: dict) -> bool:
    """True when ``approval`` has a Compliance review stage (``role == 'compliance'``)."""
    return any(
        isinstance(st, dict) and st.get("role") == "compliance" for st in (approval.get("stages") or [])
    )


def compliance_may_see_space_item(
    conn,
    space: dict,
    viewer: str,
    *,
    person: dict | None = None,
    message_id: str | None = None,
    approval: dict | None = None,
    task_id: str | None = None,
) -> bool:
    """Single rule for Compliance visibility across the product.

    - In ``division`` spaces: active Compliance officers may inspect content, approvals, citations, and
      provenance for governance and oversight.
    - In ``personal`` and ``private`` spaces: zero god-mode. Compliance sees ONLY items they were explicitly
      asked to decide on (an approval with a ``compliance`` stage) or items submitted/released to them
      (a ``release_request`` referencing the message).
    """
    if space["kind"] == "division" and can(conn, viewer, "oversight.read"):
        return True
    if not can(conn, viewer, "approvals.compliance"):
        return False
    if approval is not None and approval_has_compliance_stage(approval):
        return True
    if (
        message_id
        and conn.execute(
            "select 1 from release_request where source_message_id = %s or released_message_id = %s limit 1",
            (message_id, message_id),
        ).fetchone()
    ):
        return True
    if task_id:
        task_aprs = conn.execute("select stages from approval where task_id = %s", (task_id,)).fetchall()
        if any(approval_has_compliance_stage(a) for a in task_aprs):
            return True
        if conn.execute(
            """select 1 from release_request rr
               join message m on m.message_id in (rr.source_message_id, rr.released_message_id)
               where m.task_id = %s limit 1""",
            (task_id,),
        ).fetchone():
            return True
    return False


def viewer_may_read_approval(
    conn,
    approval: dict,
    viewer: str,
    *,
    person: dict | None = None,
    include_future_stages: bool = False,
    allow_division_compliance: bool = True,
) -> bool:
    """Single check for whether ``viewer`` may inspect ``approval`` (draft body, stages, or outcome).

    - Requester and peer access require live room visibility via ``visible_task`` (refusing removed
      members, expired wall-crossings, and late joiners to pre-join or restricted threads).
    - Compliance access follows ``compliance_may_see_space_item`` (or strictly ``approval_has_compliance_stage``
      when ``allow_division_compliance=False``).
    - Division-admin access requires a ``division_admin`` stage matching the viewer's division scope.
    - What an agent does for somebody in Conclave may be about another, private room. Then neither the room it was asked
      in nor its division's oversight gives access, and those who decide a step must be allowed to read the content.
    """
    from session_svc.approvals.confirmations import about_elsewhere, confirmation_blocked, role_step_blocked
    from session_svc.approvals.stages import can_decide_approval_stage

    if person is None:
        try:
            person = require_active_principal(conn, viewer)
        except HTTPException:
            return False
    elif not person.get("active", True) or person.get("is_service"):
        return False

    task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    if not task:
        return False
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    if not space:
        return False
    expire_wall_crossings(conn, space_id=task["space_id"], principal_id=viewer)

    member_visible = False
    try:
        visible_task(conn, approval["task_id"], viewer)
        member_visible = True
    except HTTPException:
        member_visible = False

    if approval.get("approver") == viewer and member_visible:
        return True

    stages = approval.get("stages") or []
    idx = int(approval.get("current_stage") or 0)
    cur_role = (
        stages[idx].get("role", "requester")
        if stages and idx < len(stages) and isinstance(stages[idx], dict)
        else "requester"
    )
    if (
        approval.get("status") == "pending"
        and (cur_role not in ("requester", "peer", "space_member") or member_visible)
        and can_decide_approval_stage(conn, approval, viewer)[0]
    ):
        return True

    elsewhere = about_elsewhere(approval)
    if (
        allow_division_compliance
        and not elsewhere
        and space["kind"] == "division"
        and can(conn, viewer, "oversight.read")
    ):
        return True
    readable = confirmation_blocked(conn, approval, viewer, task=task) is None
    if readable and approval_has_compliance_stage(approval) and can(conn, viewer, "approvals.compliance"):
        return True

    for st in stages:
        if not isinstance(st, dict):
            continue
        role = st.get("role", "requester")
        decided_by_me = st.get("decided_by") == viewer
        if not decided_by_me and not include_future_stages:
            continue
        if role in ("requester", "peer", "space_member") and member_visible and not elsewhere:
            return True
        if role == "access_role" and role_step_blocked(conn, approval, st, viewer, task=task) is None:
            return True
        if (
            role == "division_admin"
            and readable
            and can(conn, viewer, "approvals.division", str(st.get("division_id") or "*"))
        ):
            return True
    return False
