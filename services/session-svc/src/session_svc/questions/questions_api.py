"""Questions a run asks the people in its room: asking, answering, running out of time, and waking the run.

Every way a question can end goes through ``_settle`` or, when the run itself ends, a trigger on ``task``. All of them
take the run's row before the question's, so of two that come at once one waits and then finds the question settled.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.viewer_access import (
    effective_thread_visibility,
    live_thread_visibility,
    message_visible_in_scope,
    require_active_principal,
    room_scope,
)
from session_svc.automation.jobs import periodic
from session_svc.features.features import is_feature_enabled
from session_svc.governance.compliance import expire_wall_crossings
from session_svc.live.hub import hub
from session_svc.notifications.notify import notify, user_channel
from session_svc.questions.questions import (
    MAX_TEXT,
    BadAnswer,
    BadQuestion,
    answer_words,
    clean,
    read_answer,
    read_question,
    recommended_answer,
)
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership import _context_label_set
from session_svc.tasks.launches import AgentsCaller

FEATURE = "agent_questions"
MAX_CARDS = 3
WAIT = timedelta(days=3)
MAX_SPEC_BYTES = 60_000
OFF = "Agent questions are turned off, so the agent goes on without an answer."


class AskIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=200)
    workflow_id: str = Field(default="", max_length=300)
    question: dict[str, Any]


class AnswerIn(BaseModel):
    principal_id: str
    answer: dict[str, Any]


class WrittenIn(BaseModel):
    author: str
    text: str = Field(min_length=1, max_length=MAX_TEXT)


def questions_allowed(conn, task: dict) -> bool:
    """Whether this run may ask at all: started by a person in the conversation, itself and not a subagent of it, with
    the feature on for them."""
    if (
        not task["can_ask"]
        or task["purpose"] != "chat"
        or task["parent_task_id"] is not None
        or task["agent_role"] != "lead"
    ):
        return False
    person = conn.execute(
        "select is_service from principal where principal_id = %s", (task["requested_by"],)
    ).fetchone()
    return bool(
        person
        and not person["is_service"]
        and is_feature_enabled(conn, FEATURE, task["requested_by"], space_id=task["space_id"])
    )


def _name(conn, principal_id: str | None) -> str:
    row = conn.execute(
        "select display_name from principal where principal_id = %s", (principal_id,)
    ).fetchone()
    return row["display_name"] if row else "Someone"


def _publish(conn, q: dict) -> None:
    """The card, for those who may read it; for everyone else in the conversation only that something changed, so that
    the room shows as waiting or no longer waiting."""
    hub.publish_space_event(
        q["space_id"],
        "message",
        epoch=q["epoch"],
        task_id=q["task_id"],
        thread_root_id=q["thread_root_id"],
        vis_epoch=q["epoch"],
        vis_labels=q["label_ids"],
        conn=conn,
    )
    _, root_labels = live_thread_visibility(conn, q["space_id"], q["thread_root_id"])
    hub.publish_space_event(
        q["space_id"],
        "question",
        epoch=q["epoch"],
        thread_root_id=q["thread_root_id"],
        vis_epoch=q["epoch"],
        vis_labels=root_labels,
        conn=conn,
    )


def _settle(
    conn, q: dict, status: str, via: str, *, answer: dict | None = None, answered_by: str | None = None
) -> dict:
    """Close a pending question whose row is locked. Triggers bring the card and the notification up to date and put the
    run on the list of those to wake (migration 0043)."""
    row = conn.execute(
        """update agent_question set status = %s, via = %s, answer = %s, answer_text = %s, answered_by = %s, settled_at = now()
           where question_id = %s and status = 'pending' returning *""",
        (
            status,
            via,
            json.dumps(answer) if answer else None,
            answer_words(q["spec"], answer) if answer else "",
            answered_by,
            q["question_id"],
        ),
    ).fetchone()
    _publish(conn, row)
    asker = conn.execute("select requested_by from task where task_id = %s", (q["task_id"],)).fetchone()[
        "requested_by"
    ]
    hub.publish_space_event(user_channel(asker), "notification", conn=conn)
    return row


def _locked(conn, question_id: str) -> tuple[dict, dict]:
    """The run and then the question, locked in the order of every path that ends a run."""
    at = conn.execute("select task_id from agent_question where question_id = %s", (question_id,)).fetchone()
    if not at:
        raise HTTPException(404, "unknown question")
    task = conn.execute("select * from task where task_id = %s for share", (at["task_id"],)).fetchone()
    q = conn.execute(
        "select * from agent_question where question_id = %s for update", (question_id,)
    ).fetchone()
    return task, q


def _close_if_over(conn, task: dict, q: dict) -> dict:
    """Settle a question whose time is up or that may no longer be asked. Decided here, whoever happens to look first."""
    if q["status"] != "pending":
        return q
    if q["expires_at"] <= datetime.now(UTC):
        return _settle(conn, q, "expired", "deadline", answer=recommended_answer(q["spec"]))
    if not questions_allowed(conn, task):
        return _settle(conn, q, "withdrawn", "feature_off")
    return q


def _settled_words(conn, q: dict) -> str:
    """What became of a question, for someone whose own answer came too late."""
    if q["status"] == "answered":
        who = _name(conn, q["answered_by"])
        return f"{who} answered this already" + (
            ", in a message to the agent." if q["via"] == "message" else "."
        )
    return {
        "expired": "Nobody answered in time, so the agent went on or stopped.",
        "withdrawn": OFF,
        "cancelled": "The run has ended, so this question is closed.",
    }[q["status"]]


def _left_to_agent(answer: dict) -> bool:
    return bool(answer.get("you_decide")) or any(
        a.get("you_decide") for a in (answer.get("answers") or {}).values()
    )


def outcome(conn, q: dict) -> dict[str, Any]:
    """What the agent hears. What people wrote is under ``answer``, apart from the instructions in ``note``."""
    out: dict[str, Any] = {
        "question_id": q["question_id"],
        "status": q["status"],
        "expires_at": q["expires_at"],
    }
    if q["status"] == "pending":
        return out
    asked = q["spec"]["question"]
    out["question"] = asked
    out["go_on"] = True
    no_approval = "This is an answer to your question and not an approval: an action that needs approval still needs it."
    if q["status"] == "answered":
        out["answered_by"] = _name(conn, q["answered_by"])
        out["answer"] = q["answer_text"]
        if q["via"] == "message":
            out["note"] = (
                f"They wrote to you in place of using the card. Follow what they wrote. {no_approval}"
            )
        elif _left_to_agent(q["answer"]):
            out["note"] = (
                "Where the answer is “You decide”, choose what suits the request best and say in your result what you chose. "
                + no_approval
            )
        else:
            out["note"] = f"Go on with this answer and don't ask about it again. {no_approval}"
    elif q["status"] == "expired" and q["answer"]:
        out["answer"] = q["answer_text"]
        out["note"] = (
            "Nobody answered within 3 days. Go on with your recommended answer, given here, and say in your result that "
            f"nobody answered and what you assumed. {no_approval}"
        )
    elif q["status"] == "expired":
        out["go_on"] = False
        out["note"] = f"Nobody answered this question within 3 days: “{asked}”"
    elif q["status"] == "withdrawn":
        out["note"] = (
            "Questions were turned off before anyone answered. Make the assumption that suits the request best and list it "
            "in your result. Don't ask again."
        )
    else:
        out["go_on"] = False
        out["note"] = "The run was ended while the question was open."
    return out


def _refuse(status: int, error: str, reason: str, **more: Any) -> HTTPException:
    return HTTPException(status, {"error": error, "reason": reason, **more})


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


@periodic("agent-questions", seconds=5)
def close_overdue_questions(conn) -> int:
    """Questions nobody answered in time, or whose feature was turned off meanwhile."""
    n = 0
    allowed: dict[tuple[str, str], bool] = {}
    for r in conn.execute(
        """select q.question_id, q.task_id, q.space_id, t.requested_by, q.expires_at <= now() as due
           from agent_question q join task t using (task_id) where q.status = 'pending' order by q.expires_at limit 500"""
    ).fetchall():
        if not r["due"]:
            who = (r["requested_by"], r["space_id"])
            if who not in allowed:
                allowed[who] = is_feature_enabled(conn, FEATURE, who[0], space_id=who[1])
            if allowed[who]:
                continue
        task = conn.execute(
            "select * from task where task_id = %s for share skip locked", (r["task_id"],)
        ).fetchone()
        q = (
            task
            and conn.execute(
                "select * from agent_question where question_id = %s for update skip locked",
                (r["question_id"],),
            ).fetchone()
        )
        if q and q["status"] == "pending":
            n += _close_if_over(conn, task, q)["status"] != "pending"
    return n


def build_questions_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/questions")
    def ask(task_id: str, body: AskIn, _=AgentsCaller) -> dict:
        """Put a question to the room. The same ``call_id`` again gives back the same question and how it stands."""
        with db.tx() as conn:
            return outcome(conn, _ask(conn, task_id, body))

    @router.post("/v1/questions/{question_id}/answer")
    def answer(question_id: str, body: AnswerIn, _=EdgeOrCoreCaller) -> dict:
        """The first answer counts. Anyone later hears who gave it."""
        late: HTTPException | None = None
        with db.tx() as conn:
            seen = conn.execute(
                "select * from agent_question where question_id = %s", (question_id,)
            ).fetchone()
            if not seen:
                raise HTTPException(404, "unknown question")
            expire_wall_crossings(conn, space_id=seen["space_id"], principal_id=body.principal_id)
            if not _may_read(conn, seen, body.principal_id):
                raise HTTPException(404, "unknown question")
            task, q = _locked(conn, question_id)
            q = _close_if_over(conn, task, q)
            if q["status"] == "pending":
                space = conn.execute("select * from space where space_id = %s", (q["space_id"],)).fetchone()
                if space["archived_at"] is not None:
                    raise HTTPException(
                        409, "this room is closed" if space["closed_by"] else "this session is archived"
                    )
                try:
                    given = read_answer(q["spec"], body.answer)
                except BadAnswer as exc:
                    raise _refuse(422, "invalid_answer", exc.reason, question=exc.question_id) from exc
                from session_svc.files.room_files import log_reads
                from session_svc.governance.content_guard import (
                    classify_and_check_room_content,
                    extract_text_values,
                )

                ans_lids = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=body.principal_id,
                    texts=extract_text_values(given),
                    existing_label_ids=[],
                    epoch=int(task["epoch"]),
                    enforce_actor=True,
                    enforce_epoch=True,
                    include_space_admission=True,
                )
                if ans_lids:
                    log_reads(conn, task, "prompt", [(question_id, ans_lids, {})])
                q = _record_answer(conn, task, q, body.principal_id, given, "card")
            else:
                same = False
                if q["status"] == "answered" and q["via"] == "card" and q["answered_by"] == body.principal_id:
                    try:
                        same = read_answer(q["spec"], body.answer) == q["answer"]
                    except BadAnswer:
                        same = False
                if not same:
                    late = _refuse(409, "question_settled", _settled_words(conn, q), card=_json_view(conn, q))
            out = card_view(q, _name(conn, q["answered_by"]) if q["answered_by"] else None)
        if late:
            raise late
        return out

    @router.post("/v1/tasks/{task_id}/question-message")
    def answered_in_message(task_id: str, body: WrittenIn, _=AgentsCaller) -> dict:
        """Someone wrote to a run that waits for an answer: that is the answer. ``closed`` says whether it was, and so
        whether the run gets the message this way or still has to be given it."""
        with db.tx() as conn:
            seen = conn.execute(
                "select * from agent_question where task_id = %s and status = 'pending'", (task_id,)
            ).fetchone()
            if not seen or not _may_read(conn, seen, body.author):
                return {"closed": False}
            task, q = _locked(conn, seen["question_id"])
            if _close_if_over(conn, task, q)["status"] != "pending" or q["status"] != "pending":
                return {"closed": False}
            space = conn.execute("select * from space where space_id = %s", (q["space_id"],)).fetchone()
            if space["archived_at"]:
                return {"closed": False}
            text = clean(body.text, lines=True)
            if not text:
                return {"closed": False}
            from session_svc.files.room_files import log_reads
            from session_svc.governance.content_guard import classify_and_check_room_content

            ans_lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.author,
                texts=[text],
                existing_label_ids=[],
                epoch=int(task["epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                include_space_admission=True,
            )
            if ans_lids:
                log_reads(conn, task, "prompt", [(q["question_id"], ans_lids, {})])
            _record_answer(conn, task, q, body.author, {"message": text}, "message")
        return {"closed": True, "question_id": q["question_id"]}

    @router.get("/v1/questions/{question_id}/outcome")
    def question_outcome(question_id: str, _=AgentsCaller) -> dict:
        """How a question stands, for the run that asked. One whose time is up is settled by asking."""
        with db.tx() as conn:
            task, q = _locked(conn, question_id)
            return outcome(conn, _close_if_over(conn, task, q))

    @router.post("/v1/question-wakes/claim")
    def claim_wakes(_=AgentsCaller) -> list[dict]:
        """Settled questions whose run should be woken. Each comes back, less and less often, until it is confirmed or the
        run is over: an answer must reach its run however long the agents service was away."""
        with db.tx() as conn:
            return conn.execute(
                """update run_wake w set attempts = w.attempts + 1,
                          not_before = now() + make_interval(secs => least(300, 5 * power(2, least(w.attempts, 6))::int))
                   from agent_question q
                   where w.kind = 'question' and q.question_id = w.ref_id
                     and w.ref_id in (select ref_id from run_wake where kind = 'question' and not_before <= now()
                                      order by not_before limit 20 for update skip locked)
                   returning q.question_id, q.task_id, q.call_id, q.workflow_id, w.traceparent"""
            ).fetchall()

    @router.post("/v1/question-wakes/{question_id}/done")
    def wake_done(question_id: str, _=AgentsCaller) -> dict:
        with db.tx() as conn:
            conn.execute("delete from run_wake where kind = 'question' and ref_id = %s", (question_id,))
        return {"ok": True}

    return router


def _json_view(conn, q: dict) -> dict[str, Any]:
    view = card_view(q, _name(conn, q["answered_by"]) if q["answered_by"] else None)
    return json.loads(json.dumps(view, default=lambda v: v.isoformat()))
