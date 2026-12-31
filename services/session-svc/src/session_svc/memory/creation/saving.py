from __future__ import annotations

from typing import Any

from conclave_service import new_id

from session_svc.memory.creation.placement import Placement
from session_svc.memory.creation.wording import Wording
from session_svc.memory.schemas import UserMemoryCreateIn
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.spaces.membership.acting_for import act_as


def save_new_memory(conn, body: UserMemoryCreateIn, wording: Wording, placement: Placement) -> dict[str, Any]:
    act_as(conn, body.actor)
    row = conn.execute(
        """
        insert into memory (
          memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
          scope, owner_id, division_id, thread_root_id, kind, authority, status,
          subject_key, keywords, version, shared_room_opt_in, origin, valid_until, updated_by
        )
        values (
          %s, %s, %s, %s, %s, %s, %s, %s, false,
          %s, %s, %s, %s, %s, %s, 'active',
          %s, %s, 1, %s, 'human', %s, %s
        )
        returning *
        """,
        (
            new_id("mem"),
            placement.space_id,
            placement.epoch,
            placement.label_ids,
            wording.title,
            wording.body,
            body.actor,
            placement.pinned,
            body.scope,
            placement.owner_id,
            placement.division_id,
            placement.thread_root_id,
            body.kind,
            body.authority,
            wording.subject_key,
            wording.keywords,
            placement.shared_room_opt_in,
            body.valid_until,
            body.actor,
        ),
    ).fetchone()
    memory = dict(row)
    _record_version(conn, memory, edited_by=body.actor, change_note="Created")
    add_memory_evidence(
        conn,
        memory_id=memory["memory_id"],
        kind="edit",
        space_id=placement.space_id,
        speaker_id=body.actor,
        quote=wording.body[:400],
        label_ids=placement.label_ids,
    )
    return memory
