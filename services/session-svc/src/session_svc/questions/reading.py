from __future__ import annotations

import json
from typing import Any

from conclave_labels import Label
from conclave_policy import intern_label
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal, room_scope
from session_svc.access.viewer_access.threads import message_visible_in_scope
from session_svc.questions.publishing import _name, _settle


def _may_read(conn, q: dict, person: str) -> bool:
    """In the room, and able to read the card there: its labels, the epoch they joined in, and its thread."""
    try:
        require_active_principal(conn, person)
        space, min_epoch, mine = room_scope(conn, q["space_id"], person)
    except HTTPException:
        return False
    msg = conn.execute("select * from message where message_id = %s", (q["message_id"],)).fetchone()
    return message_visible_in_scope(conn, space, min_epoch, mine, msg)


def _taint(conn, task: dict, q: dict) -> None:
    """What someone else in the room wrote is not the requester's own word, for the rules that ask about that."""
    conn.execute(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'history', %s, %s)""",
        (
            task["task_id"],
            task["root_task_id"],
            int(intern_label(conn, Label())),
            q["message_id"],
            json.dumps({"kind": "history", "message_id": q["message_id"], "untrusted": True}),
        ),
    )


def _record_answer(conn, task: dict, q: dict, person: str, answer: dict, via: str) -> dict:
    if person != task["requested_by"]:
        _taint(conn, task, q)
    return _settle(conn, q, "answered", via, answer=answer, answered_by=person)


def card_view(q: dict, name: str | None = None) -> dict[str, Any]:
    """A question as the inbox and the page of its run show it. Only for people who may read it."""
    keys = (
        "question_id", "task_id", "space_id", "message_id", "thread_root_id", "kind", "spec", "status", "answer",
        "answer_text", "answered_by", "via", "settled_at", "expires_at", "created_at",
    )  # fmt: skip
    return {**{k: q[k] for k in keys}, "answered_by_name": name}


def open_questions_for(conn, principal_id: str, mine: set[int]) -> list[dict]:
    """The inbox: questions of this person's own runs that they may read."""
    rows = conn.execute(
        """select q.*, s.name as space_name, s.kind as space_kind from agent_question q
             join task t using (task_id) join space s on s.space_id = q.space_id
             join space_member sm on sm.space_id = q.space_id and sm.principal_id = t.requested_by
             left join message r on r.message_id = q.thread_root_id
           where q.status = 'pending' and q.expires_at > now() and t.status = 'running' and t.requested_by = %s
             and s.archived_at is null and q.label_ids <@ %s::int[]
             and (s.kind <> 'private' or q.epoch >= sm.joined_epoch)
             and (q.thread_root_id is null or (r.label_ids <@ %s::int[] and (s.kind <> 'private' or r.epoch >= sm.joined_epoch)))
           order by q.created_at desc limit 20""",
        (principal_id, sorted(mine), sorted(mine)),
    ).fetchall()
    return [{**card_view(q), "space_name": q["space_name"], "space_kind": q["space_kind"]} for q in rows]


def questions_of_run(conn, task_id: str) -> list[dict]:
    rows = conn.execute(
        """select q.*, p.display_name as answered_by_name from agent_question q
           left join principal p on p.principal_id = q.answered_by where q.task_id = %s order by q.created_at""",
        (task_id,),
    ).fetchall()
    return [card_view(q, q["answered_by_name"]) for q in rows]


def _json_view(conn, q: dict) -> dict[str, Any]:
    view = card_view(q, _name(conn, q["answered_by"]) if q["answered_by"] else None)
    return json.loads(json.dumps(view, default=lambda v: v.isoformat()))
