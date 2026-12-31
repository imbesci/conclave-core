from __future__ import annotations

import json

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.spaces.membership.task_context import _task
from session_svc.tasks.creation.child_task import place_child_task
from session_svc.tasks.creation.new_task import NewTask, TaskPlace
from session_svc.tasks.creation.root_task import place_root_task
from session_svc.tasks.creation.starting_sources import record_starting_sources


def create_task_in_tx(conn, new: NewTask) -> dict:
    if new.title and "\x00" in new.title:
        raise HTTPException(400, "title can't contain NUL characters")
    definition = _agent_definition(conn, new)
    if new.parent_task_id:
        place = place_child_task(conn, new, definition)
    else:
        place = place_root_task(conn, new, definition)
    task_id = new_id("t")
    _insert_task(conn, task_id, new, place, definition["version"])
    record_starting_sources(conn, task_id, new, place)
    is_new_chat = place.parent_task_id is None and new.purpose == "chat"
    auto_title = is_new_chat and _claim_room_title(conn, place.space_id)
    return {**_task(conn, task_id), "auto_title": auto_title}


def _agent_definition(conn, new: NewTask):
    definition = conn.execute(
        "select * from agent_definition where role = %s order by version desc limit 1", (new.agent_role,)
    ).fetchone()
    if not definition:
        raise HTTPException(400, f"no agent definition for role {new.agent_role}")
    if not new.parent_task_id and (new.agent_role == "subagent" or "*" in definition["tools"]):
        raise HTTPException(400, "subagent tasks require a parent_task_id")
    return definition


def _insert_task(conn, task_id: str, new: NewTask, place: TaskPlace, agent_version: str) -> None:
    conn.execute(
        """
        insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, parent_task_id, root_task_id,
                          scope, thread_root_id, purpose, purpose_ref, result_schema, check_answer, title, can_ask)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            task_id,
            place.space_id,
            place.epoch,
            place.requested_by,
            new.agent_role,
            agent_version,
            place.parent_task_id,
            place.root_task_id or task_id,
            place.scope,
            place.thread_root_id,
            place.purpose,
            place.purpose_ref,
            json.dumps(new.result_schema) if new.result_schema else None,
            new.check_answer and place.parent_task_id is None,
            (new.title or "").strip() or None,
            place.can_ask,
        ),
    )


def _claim_room_title(conn, space_id: str) -> bool:
    """Whether this task's answer should name the room, because nobody has named it yet."""
    claimed = conn.execute(
        """update space
           set title_source = 'pending'
           where space_id = %s
             and kind = 'personal'
             and space_id <> 'personal_' || created_by
             and archived_at is null
             and not title_customized
             and title_source = 'default'
           returning 1""",
        (space_id,),
    ).fetchone()
    return claimed is not None
