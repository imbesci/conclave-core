from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.memory.change_requests.new_request import (
    Proposal,
    Target,
    applied_directly,
    approval_stage,
    request_approval,
)
from session_svc.memory.classification import classify_for_room
from session_svc.memory.published_copies import publish_copy_to_room
from session_svc.memory.room_peers import count_room_peers
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _space


def publish_to_room(conn, proposal: Proposal, space_id: str | None) -> dict[str, Any]:
    """Copy a memory into a room; a directive for other people first needs a second member to agree."""
    space = _check_room(conn, proposal, space_id)
    label_ids = _check_labels(conn, proposal, space)
    has_peers = count_room_peers(conn, space["space_id"], proposal.actor) > 0
    if proposal.authority == "directive" and has_peers:
        target = Target(
            scope="space",
            space_id=space["space_id"],
            label_ids=list(label_ids),
            epoch=int(space["current_epoch"]),
            approval_stage=approval_stage("room_peer", "Second room member"),
        )
        return request_approval(conn, "publish_space", proposal, target)

    act_as(conn, proposal.actor)
    origin = f"Published from {proposal.memory['memory_id']}"
    return applied_directly(
        publish_copy_to_room(
            conn, proposal.as_published(), space, label_ids, change_note=origin, quote=origin
        )
    )


def _check_room(conn, proposal: Proposal, space_id: str | None):
    if not space_id:
        raise HTTPException(400, "target_space_id is required")
    if proposal.authority == "directive" and proposal.untrusted:
        raise HTTPException(
            403,
            "Untrusted memories derived from external data cannot be published as a room directive.",
        )
    space = _space(conn, space_id, for_update=False)
    if space.get("closed_by"):
        raise HTTPException(409, "target room is closed")
    is_member = conn.execute(
        "select 1 from space_member where space_id = %s and principal_id = %s",
        (space_id, proposal.actor),
    ).fetchone()
    if not is_member:
        raise HTTPException(403, "not a member of target room")
    return space


def _check_labels(conn, proposal: Proposal, space) -> list[int]:
    label_ids = classify_for_room(
        conn,
        space,
        proposal.texts,
        actor=proposal.actor,
        existing_label_ids=proposal.memory.get("label_ids") or [],
        existing_must_fit_epoch=True,
    )
    epoch = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
    if not epoch or not label_set_readable(label_ids, set(epoch["permitted_label_ids"])):
        raise HTTPException(403, "memory labels exceed target room scope")
    return label_ids
