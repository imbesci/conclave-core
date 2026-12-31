from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.threads import message_visible_in_scope
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.verification.citations.cited_answer import NOT_FOUND, Citation, CitedAnswer, Reader
from session_svc.verification.citations.references import IN_ROOM_SERVERS, References


@dataclass(frozen=True)
class SourceRoom:
    """The room the cited thing is in, usually the answer's own, and from which epoch the reader sees it."""

    space: dict[str, Any]
    first_epoch: int

    @property
    def space_id(self) -> str:
        return self.space["space_id"]


def find_source_room(conn, reader: Reader, evidence: dict[str, Any]) -> SourceRoom:
    named = evidence.get("from_space")
    space_id = named.strip() if isinstance(named, str) else ""
    if not space_id or space_id == reader.space["space_id"]:
        return SourceRoom(reader.space, reader.first_epoch)
    space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if not space:
        raise HTTPException(404, NOT_FOUND)
    member = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space_id, reader.principal_id),
    ).fetchone()
    if not member:
        raise HTTPException(404, NOT_FOUND)
    return SourceRoom(space, int(member["joined_epoch"]) if space["kind"] == "private" else 0)


def check_files(conn, reader: Reader, room: SourceRoom, artifact_ids: list[str]) -> None:
    if not artifact_ids:
        return
    rows = conn.execute(
        """select artifact_id, epoch, label_ids, deleted_at, classification_state, uploaded_by
           from artifact where artifact_id = any(%s) and space_id = %s""",
        (artifact_ids, room.space_id),
    ).fetchall()
    _require_all(
        artifact_ids,
        {
            row["artifact_id"]
            for row in rows
            if row.get("deleted_at") is None
            and (
                (row.get("classification_state") or "ready") == "ready"
                or row.get("uploaded_by") == reader.principal_id
            )
            and _is_visible(row, reader, room)
        },
    )


def check_memories(
    conn, reader: Reader, room: SourceRoom, memory_ids: list[str], evidence: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """The memories the citation points to, all of which the reader must still be able to read."""
    if not memory_ids:
        return {}
    owner = evidence.get("private_to_owner")
    if owner and owner != reader.principal_id:
        raise HTTPException(404, NOT_FOUND)
    rows = conn.execute(
        "select * from memory where memory_id = any(%s)",
        (memory_ids,),
    ).fetchall()
    memories = {row["memory_id"]: dict(row) for row in rows}
    for memory_id in memory_ids:
        memory = memories.get(memory_id)
        if not memory or not can_viewer_read_memory(
            conn,
            memory,
            reader.principal_id,
            space=room.space,
            min_epoch=room.first_epoch,
            mine=reader.label_ids,
        ):
            raise HTTPException(404, NOT_FOUND)
    return memories


def check_other_references(
    conn,
    citation: Citation,
    answer: CitedAnswer,
    reader: Reader,
    room: SourceRoom,
    references: References,
) -> None:
    task = conn.execute("select epoch from task where task_id = %s", (answer.root_task_id,)).fetchone()
    run_epoch = int(task["epoch"]) if task else 0
    if citation.server == "sandbox" and run_epoch < reader.first_epoch:
        raise HTTPException(404, NOT_FOUND)
    grid_ids = references.of("grid")
    if (citation.server == "grids" or grid_ids) and run_epoch < room.first_epoch:
        raise HTTPException(404, NOT_FOUND)
    _check_rows(conn, reader, room, "grid", grid_ids)
    _check_messages(conn, reader, room, references.of("message"))
    _check_rows(conn, reader, room, "monitor", references.of("monitor"))
    if citation.server in IN_ROOM_SERVERS and not references and run_epoch < reader.first_epoch:
        raise HTTPException(404, NOT_FOUND)


def _check_rows(conn, reader: Reader, room: SourceRoom, kind: str, ids: list[str]) -> None:
    if not ids:
        return
    rows = conn.execute(
        f"select {kind}_id, epoch, label_ids from {kind} where {kind}_id = any(%s) and space_id = %s",
        (ids, room.space_id),
    ).fetchall()
    _require_all(ids, {row[f"{kind}_id"] for row in rows if _is_visible(row, reader, room)})


def _check_messages(conn, reader: Reader, room: SourceRoom, message_ids: list[str]) -> None:
    if not message_ids:
        return
    rows = conn.execute(
        """select message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id, created_at
           from message where message_id = any(%s) and space_id = %s""",
        (message_ids, room.space_id),
    ).fetchall()
    messages = {row["message_id"]: row for row in rows}
    for message_id in message_ids:
        message = messages.get(message_id)
        if not message or not message_visible_in_scope(
            conn, room.space, room.first_epoch, reader.label_ids, message
        ):
            raise HTTPException(404, NOT_FOUND)


def _is_visible(row: dict[str, Any], reader: Reader, room: SourceRoom) -> bool:
    return int(row["epoch"]) >= room.first_epoch and label_set_readable(row["label_ids"], reader.label_ids)


def _require_all(ids: list[str], visible: set[str]) -> None:
    if not set(ids) <= visible:
        raise HTTPException(404, NOT_FOUND)
