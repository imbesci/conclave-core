from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.memory.classification import classify_for_division, classify_for_person, classify_for_room
from session_svc.memory.creation.wording import Wording
from session_svc.memory.room_peers import count_room_peers
from session_svc.memory.schemas import UserMemoryCreateIn


@dataclass(frozen=True)
class Placement:
    """Where a new memory lives and which labels it carries there."""

    space_id: str | None = None
    epoch: int | None = None
    owner_id: str | None = None
    division_id: str | None = None
    thread_root_id: str | None = None
    label_ids: list[int] = field(default_factory=list)
    shared_room_opt_in: bool = False
    pinned: bool = False


def place_memory(conn, body: UserMemoryCreateIn, wording: Wording) -> Placement:
    """Check that the person may save this memory in the scope they chose."""
    place = {
        "personal": _place_personal,
        "session": _place_in_session,
        "space": _place_in_room,
        "division": _place_in_division,
    }[body.scope]
    return place(conn, body, wording)


def _place_personal(conn, body: UserMemoryCreateIn, wording: Wording) -> Placement:
    if wording.subject_key:
        duplicate = conn.execute(
            "select 1 from memory where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'active'",
            (body.actor, wording.subject_key),
        ).fetchone()
        if duplicate:
            raise HTTPException(409, "An active personal memory with this subject_key already exists.")
    label_ids = classify_for_person(conn, body.actor, wording.texts)
    if body.shared_room_opt_in and (body.authority != "directive" or label_ids):
        raise HTTPException(400, "Only unlabelled personal directives may opt into shared rooms.")
    return Placement(owner_id=body.actor, label_ids=label_ids, shared_room_opt_in=body.shared_room_opt_in)


def _place_in_session(conn, body: UserMemoryCreateIn, wording: Wording) -> Placement:
    space = _open_room(conn, body, missing="space_id is required for session memory")
    if body.thread_root_id:
        is_thread = conn.execute(
            "select 1 from message where message_id = %s and space_id = %s",
            (body.thread_root_id, space["space_id"]),
        ).fetchone()
        if not is_thread:
            raise HTTPException(400, "unknown thread_root_id for this space")
    if wording.subject_key:
        duplicate = conn.execute(
            """select 1 from memory
               where scope = 'session' and owner_id = %s and space_id = %s
                 and coalesce(thread_root_id, '') = coalesce(%s, '')
                 and subject_key = %s and status = 'active'""",
            (body.actor, space["space_id"], body.thread_root_id, wording.subject_key),
        ).fetchone()
        if duplicate:
            raise HTTPException(409, "An active session memory with this subject_key already exists.")
    return Placement(
        space_id=space["space_id"],
        epoch=int(space["current_epoch"]),
        owner_id=body.actor,
        thread_root_id=body.thread_root_id,
        label_ids=classify_for_room(conn, space, wording.texts, actor=body.actor),
    )


def _place_in_room(conn, body: UserMemoryCreateIn, wording: Wording) -> Placement:
    space = _open_room(conn, body, missing="space_id is required for space memory")
    if (
        body.authority == "directive"
        and space["kind"] != "personal"
        and count_room_peers(conn, space["space_id"], body.actor) > 0
    ):
        raise HTTPException(
            409,
            "Creating a team-wide directive in a shared room requires a second member's confirmation. Save as a room note first, then request an upgrade to directive.",
        )
    return Placement(
        space_id=space["space_id"],
        epoch=int(space["current_epoch"]),
        label_ids=classify_for_room(conn, space, wording.texts, actor=body.actor),
        pinned=True,
    )


def _open_room(conn, body: UserMemoryCreateIn, *, missing: str):
    if not body.space_id:
        raise HTTPException(400, missing)
    space, _, _ = room_scope(conn, body.space_id, body.actor, not_member_status=403)
    if space.get("closed_by"):
        raise HTTPException(409, "this room is closed")
    return space


def _place_in_division(conn, body: UserMemoryCreateIn, wording: Wording) -> Placement:
    if not body.division_id:
        raise HTTPException(400, "division_id is required for division memory")
    if not conn.execute("select * from division where division_id = %s", (body.division_id,)).fetchone():
        raise HTTPException(404, "unknown division")
    if not can(conn, body.actor, "memory.manage", body.division_id):
        raise HTTPException(
            403,
            "Only division memory managers can create division memories directly; submit a division publication request instead.",
        )
    if body.authority == "directive":
        raise HTTPException(
            409,
            "Division directives require governed publication with separation of duties and SHA-256 attestation. Create a personal or room memory and submit a division publication request.",
        )
    if classify_for_division(conn, body.division_id, wording.texts, actor=body.actor):
        raise HTTPException(403, "Labelled/DLP-classified content cannot be saved as a division memory.")
    return Placement(division_id=body.division_id)
