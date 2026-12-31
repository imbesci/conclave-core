from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException

from session_svc.access.viewer_access.threads import (
    effective_thread_visibility,
    message_visible_in_scope,
    thread_root_visible,
)
from session_svc.calculators.house.delivery import text_with_notes
from session_svc.messages.history.taint import MemoryIn, _clean_memory_title
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads

_MAX_PIN_LENGTH = 4000


@dataclass(frozen=True)
class Pinner:
    """The room a pin is made in, and what the person or service pinning may see there."""

    space: dict[str, Any]
    joined_epoch: int | None
    permitted_label_ids: set[int]

    @property
    def is_member(self) -> bool:
        return self.joined_epoch is not None

    @property
    def first_visible_epoch(self) -> int:
        return self.joined_epoch or 0 if self.space["kind"] == "private" else 0


@dataclass(frozen=True)
class PinContent:
    title: str
    body: str
    epoch: int
    label_ids: list[int]
    task_id: str | None = None
    untrusted: bool = False
    truncated: bool = False


def content_to_pin(conn, pinner: Pinner, body: MemoryIn) -> PinContent:
    """What is pinned: a message as it was said, or typed text that may come from a task."""
    if body.source_message_id:
        return _from_message(conn, pinner, body)
    title, text = _clean_memory_title(body.title), body.body.strip()
    if not body.task_id:
        return PinContent(title, text, int(pinner.space["current_epoch"]), list(body.label_ids), body.task_id)
    task = _visible_task(conn, pinner, body.task_id)
    epoch, label_ids, _ = effective_thread_visibility(
        conn,
        pinner.space,
        epoch=int(task["epoch"]),
        label_ids={*body.label_ids, *_context_label_set(conn, task), *_prompt_label_ids(conn, task)},
        task=task,
    )
    untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    return PinContent(title, text, epoch, label_ids, body.task_id, untrusted)


def _from_message(conn, pinner: Pinner, body: MemoryIn) -> PinContent:
    message = _pinnable_message(conn, pinner, body)
    epoch, label_ids, _ = effective_thread_visibility(
        conn,
        pinner.space,
        epoch=int(message["epoch"]),
        label_ids=body.label_ids,
        source_message=message,
    )
    content = message.get("body") or {}
    text = text_with_notes(content).strip()
    return PinContent(
        title=_clean_memory_title(body.title) or _title_from(content),
        body=text[:_MAX_PIN_LENGTH],
        epoch=epoch,
        label_ids=label_ids,
        task_id=message.get("task_id"),
        untrusted=_message_is_untrusted(conn, message),
        truncated=len(text) > _MAX_PIN_LENGTH,
    )


def _pinnable_message(conn, pinner: Pinner, body: MemoryIn) -> dict[str, Any]:
    message = conn.execute(
        "select * from message where message_id = %s and space_id = %s",
        (body.source_message_id, pinner.space["space_id"]),
    ).fetchone()
    if not message_visible_in_scope(
        conn, pinner.space, pinner.first_visible_epoch, pinner.permitted_label_ids, message
    ):
        raise HTTPException(404, "unknown message")
    content = message.get("body") or {}
    if content.get("released") or content.get("no_reshare"):
        raise HTTPException(
            403,
            "Compliance-released items marked no-reshare cannot be pinned into room context.",
        )
    if body.task_id and message.get("task_id") and body.task_id != message["task_id"]:
        raise HTTPException(400, "task_id does not match source_message_id")
    return message


def _title_from(content: dict[str, Any]) -> str:
    said = str(content.get("text") or "").strip()
    first_line = (said.splitlines()[0] if said else "Pinned answer").lstrip("#*•- ").strip()
    return _clean_memory_title(first_line)[:90] or "Pinned insight"


def _message_is_untrusted(conn, message: dict[str, Any]) -> bool:
    if not message.get("task_id"):
        return message["kind"] == "agent"
    task = conn.execute("select root_task_id from task where task_id = %s", (message["task_id"],)).fetchone()
    return bool(task) and task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)


def _visible_task(conn, pinner: Pinner, task_id: str) -> dict[str, Any]:
    task = _task(conn, task_id)
    if task["space_id"] != pinner.space["space_id"]:
        raise HTTPException(403, "task does not belong to this space")
    if pinner.is_member and (
        task["epoch"] < pinner.first_visible_epoch
        or not thread_root_visible(
            conn,
            pinner.space,
            pinner.first_visible_epoch,
            pinner.permitted_label_ids,
            task.get("thread_root_id"),
        )
    ):
        raise HTTPException(404, "unknown task")
    return task


def _prompt_label_ids(conn, task: dict[str, Any]) -> set[int]:
    prompts = conn.execute(
        "select label_ids from message where task_id = %s and kind = 'task'",
        (task["root_task_id"],),
    ).fetchall()
    return {int(label_id) for prompt in prompts for label_id in (prompt.get("label_ids") or [])}
