from __future__ import annotations

from dataclasses import replace
from typing import Any

from fastapi import HTTPException

from session_svc.memory.change_requests.new_request import (
    Proposal,
    Target,
    applied_directly,
    approval_stage,
    request_approval,
)
from session_svc.memory.room_peers import count_room_peers
from session_svc.memory.versions import _record_version
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _space


def upgrade_room_note(conn, proposal: Proposal) -> dict[str, Any]:
    """Make a room note a directive: at once when nobody else is in the room, else after a second member agrees."""
    memory = proposal.memory
    if memory["scope"] != "space" or not memory.get("space_id"):
        raise HTTPException(400, "only room-scoped notes can be upgraded to a room directive")
    if proposal.untrusted:
        raise HTTPException(
            403,
            "Untrusted room notes derived from external data cannot be upgraded to a directive. Rewrite and verify the content first.",
        )
    space = _space(conn, memory["space_id"], for_update=False)
    if space.get("closed_by"):
        raise HTTPException(409, "this room is closed")
    if count_room_peers(conn, space["space_id"], proposal.actor) == 0:
        return applied_directly(_upgrade_now(conn, proposal))
    target = Target(
        scope="space",
        space_id=space["space_id"],
        label_ids=list(memory.get("label_ids") or []),
        epoch=memory.get("epoch"),
        approval_stage=approval_stage("room_peer", "Second room member"),
    )
    return request_approval(conn, "upgrade_room_directive", replace(proposal, authority="directive"), target)


def _upgrade_now(conn, proposal: Proposal) -> dict[str, Any]:
    act_as(conn, proposal.actor)
    updated = conn.execute(
        """update memory set authority = 'directive', version = version + 1, updated_at = now(), updated_by = %s
           where memory_id = %s returning *""",
        (proposal.actor, proposal.memory["memory_id"]),
    ).fetchone()
    note = "Upgraded to room directive (solo room)"
    _record_version(conn, dict(updated), edited_by=proposal.actor, change_note=note)
    return dict(updated)
