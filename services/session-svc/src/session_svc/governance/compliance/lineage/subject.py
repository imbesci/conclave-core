from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from fastapi import HTTPException


@dataclass(frozen=True)
class Asked:
    """The one thing whose origin is asked for."""

    message_id: str | None = None
    artifact_id: str | None = None
    task_id: str | None = None
    approval_id: str | None = None


@dataclass(frozen=True)
class Subject:
    """That thing as found, with the room, epoch and run it belongs to and the labels it carries."""

    space_id: str
    epoch: int
    label_ids: list[int]
    root_task_id: str | None = None
    thread_root_id: str | None = None
    message: dict[str, Any] | None = field(default=None, repr=False)
    artifact: dict[str, Any] | None = field(default=None, repr=False)
    approval: dict[str, Any] | None = field(default=None, repr=False)


def find_subject(conn, asked: Asked) -> Subject:
    if asked.message_id:
        return _message_subject(conn, asked.message_id)
    if asked.artifact_id:
        return _artifact_subject(conn, asked.artifact_id)
    if asked.approval_id:
        approval = _find(conn, "approval", "approval_id", asked.approval_id)
        task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
        return _run_subject(conn, task, approval=approval)
    if asked.task_id:
        return _run_subject(conn, _find(conn, "task", "task_id", asked.task_id))
    raise HTTPException(400, "provide message_id, artifact_id, task_id or approval_id")


def _find(conn, table: str, key: str, value: str) -> dict[str, Any]:
    row = conn.execute(f"select * from {table} where {key} = %s", (value,)).fetchone()
    if not row:
        raise HTTPException(404, f"unknown {table}")
    return row


def _message_subject(conn, message_id: str) -> Subject:
    message = _find(conn, "message", "message_id", message_id)
    thread_root_id, root_task_id = message.get("thread_root_id"), None
    if message["task_id"]:
        task = conn.execute(
            "select root_task_id, space_id, thread_root_id from task where task_id = %s",
            (message["task_id"],),
        ).fetchone()
        if task and task["space_id"] == message["space_id"]:
            root_task_id = task["root_task_id"]
            thread_root_id = thread_root_id or task.get("thread_root_id")
    return Subject(
        space_id=message["space_id"],
        epoch=message["epoch"],
        label_ids=list(message["label_ids"]),
        root_task_id=root_task_id,
        thread_root_id=thread_root_id,
        message=message,
    )


def _artifact_subject(conn, artifact_id: str) -> Subject:
    artifact, root_task_id = _find(conn, "artifact", "artifact_id", artifact_id), None
    if artifact["task_id"]:
        task = conn.execute(
            "select root_task_id, space_id from task where task_id = %s", (artifact["task_id"],)
        ).fetchone()
        if task and task["space_id"] == artifact["space_id"]:
            root_task_id = task["root_task_id"]
    return Subject(
        space_id=artifact["space_id"],
        epoch=artifact["epoch"],
        label_ids=list(artifact["label_ids"]),
        root_task_id=root_task_id,
        artifact=artifact,
    )


def _run_subject(conn, task: dict[str, Any], *, approval: dict[str, Any] | None = None) -> Subject:
    read = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s", (task["root_task_id"],)
    ).fetchall()
    return Subject(
        space_id=task["space_id"],
        epoch=task["epoch"],
        label_ids=[row["label_id"] for row in read],
        root_task_id=task["root_task_id"],
        thread_root_id=task.get("thread_root_id"),
        approval=approval,
    )


def with_origin_elsewhere(conn, subject: Subject) -> Subject:
    """The subject with the run it came from even if that ran in another room, for compliance only."""
    if subject.root_task_id:
        return subject
    root_task_id = None
    if subject.message:
        root_task_id = _root_task_of(conn, subject.message["task_id"])
        if not root_task_id:
            root_task_id = _root_task_of_original(conn, subject.message["body"])
    elif subject.artifact:
        root_task_id = _root_task_of(conn, subject.artifact["task_id"])
    return replace(subject, root_task_id=root_task_id)


def _root_task_of_original(conn, body: dict[str, Any]) -> str | None:
    original_id = body.get("source_message_id") or body.get("shared_from_message_id")
    if not original_id:
        return None
    original = conn.execute("select task_id from message where message_id = %s", (original_id,)).fetchone()
    return _root_task_of(conn, original["task_id"]) if original else None


def _root_task_of(conn, task_id: str | None) -> str | None:
    if not task_id:
        return None
    task = conn.execute("select root_task_id from task where task_id = %s", (task_id,)).fetchone()
    return task["root_task_id"] if task else None


def record_compliance_view(conn, viewer: str, asked: Asked) -> None:
    conn.execute(
        "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
        (
            asked.message_id or asked.artifact_id or asked.task_id or asked.approval_id or "",
            json.dumps({"viewer": viewer, **asdict(asked)}),
        ),
    )
