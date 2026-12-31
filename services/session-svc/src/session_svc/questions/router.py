"""Questions a run asks the people in its room: asking, answering, running out of time, and waking the run.

Every way a question can end goes through ``_settle`` or, when the run itself ends, a trigger on ``task``. All of them
take the run's row before the question's, so of two that come at once one waits and then finds the question settled.
"""

from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.questions.answers import read_answer
from session_svc.questions.asking import _ask, _refuse
from session_svc.questions.parsing import BadAnswer, clean
from session_svc.questions.publishing import _close_if_over, _locked, _name, _settled_words, outcome
from session_svc.questions.reading import _json_view, _may_read, _record_answer, card_view
from session_svc.questions.schemas import AnswerIn, AskIn, WrittenIn
from session_svc.tasks.launches.outcomes import AgentsCaller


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
                from session_svc.governance.content_guard.checking import classify_and_check_room_content
                from session_svc.governance.content_guard.normalizing import extract_text_values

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
            from session_svc.governance.content_guard.checking import classify_and_check_room_content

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
