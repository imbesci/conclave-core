from __future__ import annotations

import json

from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.verification.checks.settings import current_check, room_modes
from session_svc.verification.checks.starting import start_check
from session_svc.verification.send_gate.content import _outgoing, leaves_firm
from session_svc.verification.send_gate.enforcement import _blocked, _problem


def _effective_room_mode(conn, space_id: str, principal_id: str | None = None) -> str:
    from session_svc.verification.checks.settings import _verification_enabled_for_space

    if not _verification_enabled_for_space(conn, space_id, principal_id):
        return "off"
    return room_modes(conn, space_id)["effective"]


def approval_requested(conn, approval: dict, task: dict) -> dict:
    """Called when something asks to go out: start its check if the rule is on. An approval given before the rule was
    turned on doesn't cover it, so that one goes back to its approvers."""
    if not leaves_firm(approval["tool"]) or approval["status"] not in ("pending", "approved"):
        return approval
    if _effective_room_mode(conn, task["space_id"], task.get("requested_by")) != "required":
        return approval
    check_approval(conn, approval, task)
    if approval["status"] == "approved" and _problem(
        conn, "approval", approval["approval_id"], approval["args_digest"]
    ):
        stages = [
            {**s, "status": "pending", "decided_by": None, "decided_at": None}
            for s in approval.get("stages") or []
        ]
        conn.execute(
            """delete from notification
               where source ->> 'approval_id' = %s and source ? 'approval_id' and kind = 'approval.waiting'""",
            (approval["approval_id"],),
        )
        return conn.execute(
            """update approval set status = 'pending', current_stage = 0, decided_at = null, stages = %s
               where approval_id = %s returning *""",
            (json.dumps(stages), approval["approval_id"]),
        ).fetchone()
    return approval


def check_approval(conn, approval: dict, task: dict, *, again: bool = False) -> dict:
    return start_check(
        conn,
        kind="approval",
        subject_id=approval["approval_id"],
        space_id=task["space_id"],
        epoch=task["epoch"],
        label_ids=_context_label_set(conn, task),
        sha=approval["args_digest"],
        root_task_id=task["root_task_id"],
        requested_by=approval["approver"],
        required=True,
        again=again,
    )


def _required(conn, kind: str, subject_id: str, space_id: str, *, principal_id: str | None = None) -> bool:
    """The rule applies now, or it applied when this was asked for — unless the verification feature flag itself is off."""
    from session_svc.verification.checks.settings import _verification_enabled_for_space

    if not _verification_enabled_for_space(conn, space_id, principal_id):
        return False
    check = current_check(conn, kind, subject_id)
    return (
        bool(check and check["required"]) or _effective_room_mode(conn, space_id, principal_id) == "required"
    )


def require_passed_approval(conn, approval: dict, task: dict) -> None:
    if not leaves_firm(approval["tool"]) or not _required(
        conn, "approval", approval["approval_id"], task["space_id"], principal_id=task.get("requested_by")
    ):
        return
    if _outgoing(approval) is None:
        raise _blocked(
            "failed",
            "What would be sent isn't recorded with this request, so it can't be checked. Send it back.",
        )
    problem = _problem(conn, "approval", approval["approval_id"], approval["args_digest"])
    if problem:
        raise _blocked(*problem)


def approval_requires_in_app_check(conn, approval: dict, space_id: str) -> bool:
    """True when an outgoing approval requires verification that hasn't passed yet."""
    if not leaves_firm(approval["tool"]):
        return False
    t_row = conn.execute(
        "select requested_by from task where task_id = %s", (approval["task_id"],)
    ).fetchone()
    req_by = t_row["requested_by"] if t_row else None
    if not _required(conn, "approval", approval["approval_id"], space_id, principal_id=req_by):
        return False
    if _outgoing(approval) is None:
        return True
    return _problem(conn, "approval", approval["approval_id"], approval["args_digest"]) is not None
