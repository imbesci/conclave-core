from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.memory.classification import classify_for_room
from session_svc.memory.room_events import announce_memory_change
from session_svc.memory.route_helpers import _require_memory_enabled
from session_svc.memory.text_safety import assert_no_secrets
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.messages.history.pins.content import PinContent, Pinner, content_to_pin
from session_svc.messages.history.taint import MemoryIn
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _principal, _space


def create_pin(conn, space_id: str, body: MemoryIn) -> dict[str, Any]:
    """Pin a message or a note to the room, never more widely readable than where it came from."""
    expire_wall_crossings(conn, space_id=space_id)
    space = _space(conn, space_id, for_update=False)
    creator = _principal(conn, body.created_by)
    pinner = _check_pinner(conn, space, creator, body)
    content = content_to_pin(conn, pinner, body)
    label_ids = _check_content(conn, pinner, creator, content)
    row = _save(conn, space_id, body, content, label_ids)
    announce_memory_change(conn, space_id, content.epoch, label_ids)
    shown = {key: value for key, value in row.items() if key != "tsv"}
    return {**shown, "created_by_name": creator["display_name"]}


def _check_pinner(conn, space, creator, body: MemoryIn) -> Pinner:
    if not creator.get("active", True):
        raise HTTPException(403, "account is inactive")
    _require_memory_enabled(conn, body.created_by, space_id=space["space_id"])
    member = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space["space_id"], body.created_by),
    ).fetchone()
    if not member and not creator.get("is_service"):
        raise HTTPException(403, "not a member")
    return Pinner(
        space=space,
        joined_epoch=int(member["joined_epoch"]) if member else None,
        permitted_label_ids=set(viewer_permitted(conn, body.created_by)),
    )


def _check_content(conn, pinner: Pinner, creator, content: PinContent) -> list[int]:
    """The labels the pin gets, refused if the person or the room may not have them."""
    space = pinner.space
    label_ids = classify_for_room(
        conn,
        space,
        [content.title, content.body],
        actor=None if creator.get("is_service") else creator["principal_id"],
        existing_label_ids=content.label_ids,
        epoch=content.epoch,
    )
    if not content.body:
        raise HTTPException(400, "memory body cannot be empty")
    assert_no_secrets(content.title, content.body)
    if label_ids and not label_set_readable(label_ids, pinner.permitted_label_ids):
        raise HTTPException(403, "creator lacks required label entitlements")
    epoch = epoch_info(conn, space["space_id"], content.epoch)
    if not epoch or not label_set_readable(label_ids, set(epoch["permitted_label_ids"])):
        raise HTTPException(403, "memory labels exceed epoch scope")
    current = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
    if current and not label_set_readable(label_ids, set(current["permitted_label_ids"])):
        raise HTTPException(403, "memory labels exceed current room scope")
    return label_ids


def _save(conn, space_id: str, body: MemoryIn, content: PinContent, label_ids: list[int]) -> dict[str, Any]:
    conn.execute("select set_config('conclave.actor', %s, true)", (body.created_by,))
    row = conn.execute(
        """
        insert into memory (
          memory_id, space_id, epoch, task_id, source_message_id, label_ids,
          title, body, created_by, pinned, untrusted, truncated,
          scope, kind, authority, status, origin, updated_by
        )
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'space', 'reference', 'data', 'active', 'human', %s)
        returning *
        """,
        (
            new_id("mem"),
            space_id,
            content.epoch,
            content.task_id,
            body.source_message_id,
            label_ids,
            content.title,
            content.body,
            body.created_by,
            body.pinned,
            content.untrusted,
            content.truncated,
            body.created_by,
        ),
    ).fetchone()
    _record_version(conn, dict(row), edited_by=body.created_by, change_note="Pinned to room")
    add_memory_evidence(
        conn,
        memory_id=row["memory_id"],
        kind="pin",
        space_id=space_id,
        message_id=body.source_message_id,
        task_id=content.task_id,
        speaker_id=body.created_by,
        quote=content.body[:400],
        label_ids=label_ids,
    )
    return dict(row)
