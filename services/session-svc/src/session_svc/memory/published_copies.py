from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_service import new_id

from session_svc.memory.evidence_copies import _copy_source_evidence
from session_svc.memory.room_events import announce_memory_change
from session_svc.memory.versions import _record_version, add_memory_evidence


@dataclass(frozen=True)
class PublishedMemory:
    """The text and standing of a memory that is copied into a room or a division."""

    source_memory_id: str | None
    title: str
    body: str
    kind: str
    authority: str
    subject_key: str
    keywords: list[str]
    created_by: str
    published_by: str
    untrusted: bool = False


def publish_copy_to_room(
    conn, memory: PublishedMemory, space, label_ids: list[int], *, change_note: str, quote: str
) -> dict[str, Any]:
    space_id, epoch = space["space_id"], int(space["current_epoch"])
    memory_id = new_id("mem")
    row = conn.execute(
        """
        insert into memory (
          memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
          scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
          version, origin, updated_by
        )
        values (%s, %s, %s, %s, %s, %s, %s, true, %s, 'space', null, null, %s, %s, 'active', %s, %s, 1, 'published', %s)
        returning *
        """,
        (
            memory_id,
            space_id,
            epoch,
            label_ids,
            memory.title,
            memory.body,
            memory.created_by,
            memory.untrusted,
            memory.kind,
            memory.authority,
            memory.subject_key,
            memory.keywords,
            memory.published_by,
        ),
    ).fetchone()
    _record_origin(conn, memory, dict(row), change_note, quote, space_id=space_id, label_ids=label_ids)
    announce_memory_change(conn, space_id, epoch, label_ids)
    return dict(row)


def publish_copy_to_division(
    conn, memory: PublishedMemory, division_id: str, *, change_note: str, quote: str
) -> dict[str, Any]:
    row = conn.execute(
        """
        insert into memory (
          memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
          scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
          version, origin, updated_by
        )
        values (%s, null, null, '{}', %s, %s, %s, false, false, 'division', null, %s, %s, %s, 'active', %s, %s, 1, 'published', %s)
        returning *
        """,
        (
            new_id("mem"),
            memory.title,
            memory.body,
            memory.created_by,
            division_id,
            memory.kind,
            memory.authority,
            memory.subject_key,
            memory.keywords,
            memory.published_by,
        ),
    ).fetchone()
    _record_origin(conn, memory, dict(row), change_note, quote)
    return dict(row)


def _record_origin(
    conn, memory: PublishedMemory, row: dict[str, Any], change_note: str, quote: str, **evidence_scope
) -> None:
    _record_version(conn, row, edited_by=memory.published_by, change_note=change_note)
    _copy_source_evidence(conn, memory.source_memory_id, row["memory_id"])
    add_memory_evidence(
        conn,
        memory_id=row["memory_id"],
        kind="publish",
        speaker_id=memory.created_by,
        quote=quote,
        **evidence_scope,
    )
