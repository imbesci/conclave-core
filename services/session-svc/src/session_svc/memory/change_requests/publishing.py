from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.memory.change_requests.loading import load_memory_to_publish
from session_svc.memory.change_requests.new_request import Proposal
from session_svc.memory.change_requests.to_division import publish_to_division
from session_svc.memory.change_requests.to_room import publish_to_room
from session_svc.memory.change_requests.upgrading import upgrade_room_note
from session_svc.memory.memory_rules import VALID_AUTHORITIES


def create_publish_or_upgrade_request(
    conn,
    *,
    actor: str,
    memory_id: str,
    request_kind: str,
    target_space_id: str | None = None,
    target_division_id: str | None = None,
    target_authority: str = "data",
    rationale: str = "",
) -> dict[str, Any]:
    """Create a governed change request for:
    - `upgrade_room_directive` (Locked Decision #8): upgrading a shared-room note to a team-wide directive (4-eyes `room_peer`).
    - `publish_space`: publishing a personal/session memory into a room.
    - `publish_division` (Locked Decision #9): publishing an unlabelled memory to a division (`memory.manage`, separation of duties).
    """
    if request_kind not in ("upgrade_room_directive", "publish_space", "publish_division"):
        raise HTTPException(400, f"invalid request_kind: {request_kind!r}")
    if target_authority not in VALID_AUTHORITIES:
        raise HTTPException(400, f"invalid target_authority: {target_authority!r}")

    memory = load_memory_to_publish(conn, actor, memory_id)
    proposal = Proposal(actor, memory, target_authority, rationale)
    if request_kind == "upgrade_room_directive":
        return upgrade_room_note(conn, proposal)
    if request_kind == "publish_space":
        return publish_to_room(conn, proposal, target_space_id)
    return publish_to_division(conn, proposal, target_division_id)
