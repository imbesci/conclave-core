from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id

from session_svc.approvals.confirmations import about_elsewhere
from session_svc.live.hub.live_hub import hub

_STEP_BY = {
    "requester": "the person who asked",
    "peer": "another member of the room",
    "space_member": "another member of the room",
    "compliance": "Compliance",
    "division_admin": "a division administrator",
}


def step_by(stage: dict[str, Any]) -> str:
    """Who has to decide a step, in plain words."""
    if stage.get("role") == "access_role":
        return f"somebody with the role {stage.get('role_name') or 'chosen for this'}"
    return _STEP_BY.get(stage.get("role", "requester"), "an approver")


def waiting_for(conn, approval: dict) -> str | None:
    """Whom an approval waits for, without saying what it is about. ``None`` once it is settled."""
    if approval["status"] != "pending":
        return None
    stages, i = approval.get("stages") or [], int(approval.get("current_stage") or 0)
    stage = stages[i] if i < len(stages) else {"role": "requester"}
    if stage["role"] == "requester":
        row = conn.execute(
            "select display_name from principal where principal_id = %s", (approval["approver"],)
        ).fetchone()
        return row["display_name"] if row else approval["approver"]
    return step_by(stage)


def bare_card(conn, approval: dict) -> dict[str, Any]:
    """The card for something that is not about the room it was asked in: that an answer is awaited, and from whom.

    Everybody in the room gets this. Those who may see more ask for the approval itself, which checks who they are.
    """
    return {
        "approval_id": approval["approval_id"],
        "scoped": True,
        "waiting_for": waiting_for(conn, approval),
    }


def without_details(conn, approval: dict) -> dict[str, Any]:
    """An approval as somebody else in the room may see it when it is not about that room."""
    return {
        "approval_id": approval["approval_id"],
        "task_id": approval["task_id"],
        "approver": approval["approver"],
        "tool": "",
        "status": approval["status"],
        "summary": bare_card(conn, approval),
        "stages": [],
        "current_stage": 0,
        "expires_at": approval["expires_at"],
        "created_at": approval["created_at"],
        "decided_at": approval["decided_at"],
    }


def post_card(
    conn, *, space: dict, task: dict, approval: dict, card: dict[str, Any], label_ids: list[int]
) -> None:
    """Show a waiting approval in the conversation it was asked in, once, and in the channels connected to the room."""
    from session_svc.access.viewer_access.threads import effective_thread_visibility

    eff_epoch, eff_labels, root_id = effective_thread_visibility(
        conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=task
    )
    scoped = about_elsewhere(approval)
    body = json.dumps(bare_card(conn, approval) if scoped else card)
    existing = conn.execute(
        "select message_id from message where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
        (task["task_id"], approval["approval_id"]),
    ).fetchone()
    if existing:
        conn.execute(
            "update message set body = %s, epoch = %s, label_ids = %s, thread_root_id = %s where message_id = %s",
            (body, eff_epoch, eff_labels, root_id, existing["message_id"]),
        )
    else:
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
               values (%s, %s, %s, 'system', 'approval', %s, %s, %s, %s)""",
            (new_id("msg"), task["space_id"], eff_epoch, body, eff_labels, task["task_id"], root_id),
        )
    hub.publish_space_event(
        space["space_id"],
        "message",
        epoch=eff_epoch,
        task_id=task["task_id"],
        thread_root_id=root_id,
        vis_epoch=eff_epoch,
        vis_labels=eff_labels,
        conn=conn,
    )
    if not scoped:
        from session_svc.teams.bridge.publishing import publish_approval_to_bridges

        publish_approval_to_bridges(
            conn, space=space, epoch=eff_epoch, approval=approval, task_label_ids=eff_labels
        )


def update_bare_card(conn, approval: dict) -> None:
    """After a decision: the room hears whom it waits for now. That it no longer waits, however that came about, is written
    by a trigger on ``approval`` (migration 0049)."""
    if about_elsewhere(approval):
        conn.execute(
            "update message set body = %s where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
            (json.dumps(bare_card(conn, approval)), approval["task_id"], approval["approval_id"]),
        )
