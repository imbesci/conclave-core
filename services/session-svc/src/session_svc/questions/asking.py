from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.notifications.notify import notify
from session_svc.questions.parsing import BadQuestion
from session_svc.questions.publishing import _close_if_over, _publish, questions_allowed
from session_svc.questions.question_shapes import read_question
from session_svc.questions.schemas import MAX_CARDS, MAX_SPEC_BYTES, WAIT, AskIn
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.task_context import _context_label_set


def _refuse(status: int, error: str, reason: str, **more: Any) -> HTTPException:
    return HTTPException(status, {"error": error, "reason": reason, **more})


def _store_question(conn, task_id: str, body: AskIn, task) -> dict:
    try:
        spec = read_question(body.question)
    except BadQuestion as exc:
        raise _refuse(
            422,
            "invalid_question",
            "The question was not shown. Correct it and ask again.",
            problems=exc.problems,
        ) from exc
    if len(json.dumps(spec)) > MAX_SPEC_BYTES:
        raise _refuse(
            422,
            "invalid_question",
            "The question was not shown. It is too long: shorten its texts.",
            problems=[],
        )
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    if space["archived_at"] is not None:
        raise HTTPException(409, "this room is closed")
    read = _context_label_set(conn, task)
    info = epoch_info(conn, space["space_id"], task["epoch"])
    if not info or not label_set_readable(read, set(info["permitted_label_ids"])):
        raise _refuse(
            403,
            "question_blocked",
            "You have read something that not everyone here may see, so you can't ask in this room. Make an assumption and say so.",
        )
    epoch, labels, root_id = effective_thread_visibility(
        conn, space, epoch=int(task["epoch"]), label_ids=read, task=task
    )
    question_id, message_id = new_id("qst"), new_id("msg")
    expires_at = datetime.now(UTC) + WAIT
    card = {
        "question_id": question_id,
        "status": "pending",
        "spec": spec,
        "expires_at": expires_at.isoformat(),
    }
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
           values (%s, %s, %s, 'agent:lead', 'question', %s, %s, %s, %s)""",
        (message_id, space["space_id"], epoch, json.dumps(card), labels, task_id, root_id),
    )
    q = conn.execute(
        """insert into agent_question (question_id, task_id, call_id, workflow_id, space_id, epoch, thread_root_id,
                                       message_id, label_ids, kind, spec, expires_at)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
        (
            question_id,
            task_id,
            body.call_id,
            body.workflow_id,
            space["space_id"],
            epoch,
            root_id,
            message_id,
            labels,
            spec["kind"],
            json.dumps(spec),
            expires_at,
        ),
    ).fetchone()
    _publish(conn, q)
    where = "" if space["kind"] == "personal" else f" in {space['name']}"
    notify(
        conn,
        [task["requested_by"]],
        kind="question.waiting",
        severity="action",
        title=f"The agent has a question{where}",
        safe_title=f"The agent has a question{where}",
        body=spec["question"],
        link=f"/spaces/{space['space_id']}/messages/{message_id}",
        space_id=space["space_id"],
        epoch=epoch,
        label_ids=labels,
        source={"question_id": question_id, "message_id": message_id, "thread_root_id": root_id},
        dedupe_key=f"question:{question_id}",
    )
    return q


def _ask(conn, task_id: str, body: AskIn) -> dict:
    task = conn.execute("select * from task where task_id = %s for update", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    asked = conn.execute(
        "select * from agent_question where task_id = %s and call_id = %s for update", (task_id, body.call_id)
    ).fetchone()
    if asked:
        if body.workflow_id and body.workflow_id != asked["workflow_id"]:
            conn.execute(
                "update agent_question set workflow_id = %s where question_id = %s",
                (body.workflow_id, asked["question_id"]),
            )
        return _close_if_over(conn, task, asked)
    if task["status"] != "running":
        raise HTTPException(409, f"task is {task['status']}")
    if not questions_allowed(conn, task):
        raise _refuse(
            403,
            "questions_off",
            "You can't ask questions in this run. Make the assumption that suits the request best and list it in your result.",
        )
    before = conn.execute("select status from agent_question where task_id = %s", (task_id,)).fetchall()
    if any(r["status"] == "pending" for r in before):
        raise _refuse(
            409,
            "question_open",
            "Another question is still open. Ask one at a time, and put related questions into one questionnaire.",
        )
    if len(before) >= MAX_CARDS:
        raise _refuse(
            409,
            "question_limit",
            f"You have asked {MAX_CARDS} times in this run, which is the most allowed. Don't ask again: make sensible "
            "assumptions and list them in your result.",
        )
    return _store_question(conn, task_id, body, task)
