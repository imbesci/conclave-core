from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.access.viewer_access.approvals import compliance_may_see_space_item
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.access.viewer_access.threads import thread_root_visible
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.membership.lookups import _space

NOT_FOUND = "citation not found"

_ALLOWED_SERVERS = frozenset(
    {"store1", "docs", "room_files", "memory", "crm", "sandbox", "artifacts", "grids", "conclave"}
)


@dataclass(frozen=True)
class Citation:
    """What was clicked: a source, in the message or the task that cites it."""

    server: str
    object_ref: str
    message_id: str | None
    task_id: str | None


@dataclass(frozen=True)
class CitedAnswer:
    """The room, epoch and run of the answer with the citation."""

    space_id: str
    epoch: int
    root_task_id: str
    thread_root_id: str | None
    label_ids: list[int] | None = None


@dataclass(frozen=True)
class Reader:
    """Who opens the citation, and what they may see in the answer's room."""

    principal_id: str
    label_ids: set[int]
    space: dict[str, Any]
    first_epoch: int
    joined_epoch: int | None
    by_oversight: bool

    def can_read(self, label_ids: list[int]) -> bool:
        return self.by_oversight or label_set_readable(label_ids, self.label_ids)


def read_citation(server: str, object_ref: str, message_id: str | None, task_id: str | None) -> Citation:
    server, ref = (server or "").strip(), (object_ref or "").strip()
    if server not in _ALLOWED_SERVERS:
        raise HTTPException(400, "unsupported citation server")
    if (
        not ref
        or len(ref) > 256
        or ref == "."
        or ".." in ref.split("/")
        or any(ord(char) < 32 or ord(char) == 127 for char in ref)
    ):
        raise HTTPException(400, "invalid citation object_ref")
    return Citation(server, ref, message_id, task_id)


def open_answer(conn, citation: Citation, viewer: str) -> tuple[CitedAnswer, Reader]:
    """The answer and what the viewer may see around it, refused as unknown if they can't open the answer."""
    person = require_active_principal(conn, viewer)
    expire_wall_crossings(conn, principal_id=viewer)
    answer = _find_answer(conn, citation)
    space = _space(conn, answer.space_id, for_update=False)
    label_ids = set(viewer_permitted(conn, viewer))
    member = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (answer.space_id, viewer),
    ).fetchone()
    by_oversight = not member and compliance_may_see_space_item(
        conn,
        space,
        viewer,
        person=person,
        message_id=citation.message_id,
        task_id=answer.root_task_id if citation.task_id else None,
    )
    joined_epoch = int(member["joined_epoch"]) if member else None
    first_epoch = joined_epoch or 0 if space["kind"] == "private" else 0
    reader = Reader(viewer, label_ids, space, first_epoch, joined_epoch, by_oversight)
    if by_oversight:
        _record_oversight(conn, citation, viewer)
    elif (
        not member
        or (answer.epoch or 0) < first_epoch
        or not thread_root_visible(conn, space, first_epoch, label_ids, answer.thread_root_id)
    ):
        raise HTTPException(404, NOT_FOUND)
    if answer.label_ids is not None and not reader.can_read(answer.label_ids):
        raise HTTPException(404, NOT_FOUND)
    return answer, reader


def _find_answer(conn, citation: Citation) -> CitedAnswer:
    if citation.message_id:
        return _answer_in_message(conn, citation.message_id)
    if not citation.task_id:
        raise HTTPException(400, "provide message_id or task_id")
    task = _find_task(conn, citation.task_id)
    if not task:
        raise HTTPException(404, NOT_FOUND)
    return CitedAnswer(
        space_id=task["space_id"],
        epoch=task["epoch"],
        root_task_id=task["root_task_id"],
        thread_root_id=task.get("thread_root_id"),
    )


def _answer_in_message(conn, message_id: str) -> CitedAnswer:
    message = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    if not message or not message.get("task_id"):
        raise HTTPException(404, NOT_FOUND)
    task = _find_task(conn, message["task_id"])
    if not task or task["space_id"] != message["space_id"]:
        raise HTTPException(404, NOT_FOUND)
    return CitedAnswer(
        space_id=message["space_id"],
        epoch=message["epoch"],
        root_task_id=task["root_task_id"],
        thread_root_id=message.get("thread_root_id") or task.get("thread_root_id"),
        label_ids=list(message.get("label_ids") or []),
    )


def _find_task(conn, task_id: str) -> dict[str, Any] | None:
    return conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()


def _record_oversight(conn, citation: Citation, viewer: str) -> None:
    seen = {"viewer": viewer, "message_id": citation.message_id, "task_id": citation.task_id}
    conn.execute(
        "insert into audit_event (stream, record_id, op, record) values ('citation_access', %s, 'read', %s)",
        (f"{citation.server}:{citation.object_ref}", json.dumps(seen)),
    )
