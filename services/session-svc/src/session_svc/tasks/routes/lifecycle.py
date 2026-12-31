from __future__ import annotations

from conclave_db import Database
from conclave_service import AppCaller
from fastapi import APIRouter, HTTPException

from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.task_context import _task
from session_svc.tasks.auto_title import _sanitize_auto_title
from session_svc.tasks.ending import _SHOULD_HAVE_WORKFLOW, UNSTARTED_SECONDS, _end_lost, end_run
from session_svc.tasks.schemas import (
    _AGENTS,
    _AGENTS_WORKER_OR_CORE,
    AtWorkIn,
    AutoTitleIn,
    RunIdsIn,
    StatusIn,
    StoppedIn,
)


def _set_status(task_id: str, body: StatusIn, db: Database) -> dict:
    with db.tx() as conn:
        if body.status == "done":
            t = conn.execute(
                "select purpose, parent_task_id from task where task_id = %s", (task_id,)
            ).fetchone()
            if t and t["purpose"] not in ("chat", "workflow") and t["parent_task_id"] is None:
                raise HTTPException(409, "a background run ends with a result")
        end_run(conn, task_id, body.status, body.usage)
    return {"ok": True}


def _lost(body: RunIdsIn, db: Database) -> dict:
    ended = []
    for task_id in body.task_ids:
        with db.tx() as conn:
            if conn.execute(
                f"select 1 from task t where t.task_id = %(id)s and {_SHOULD_HAVE_WORKFLOW} for update of t",
                {"id": task_id, "age": UNSTARTED_SECONDS},
            ).fetchone():
                _end_lost(conn, task_id)
                ended.append(task_id)
    return {"ended": ended}


def _reopen(task_id: str, db: Database) -> dict:
    with db.tx() as conn:
        task = _task(conn, task_id)
        if task["parent_task_id"] is None:
            raise HTTPException(400, "only a subagent can be put back to work")
        parent = conn.execute(
            "select status from task where task_id = %s for share", (task["parent_task_id"],)
        ).fetchone()
        if not parent or parent["status"] != "running":
            raise HTTPException(409, "parent task is not running")
        row = conn.execute(
            """update task set status = 'running', ended_at = null
                   where task_id = %s and status in ('running', 'done', 'failed') returning *""",
            (task_id,),
        ).fetchone()
        if not row:
            raise HTTPException(409, "this subagent was stopped")
        return row


def _set_auto_title(task_id: str, body: AutoTitleIn, db: Database) -> dict:
    cleaned = _sanitize_auto_title(body.title)
    with db.tx() as conn:
        task = _task(conn, task_id)
        if task["parent_task_id"] is not None or task.get("purpose") != "chat":
            raise HTTPException(400, "auto-title is only valid for root chat tasks")
        space = _space(conn, task["space_id"], for_update=True)
        if space["kind"] != "personal" or space["space_id"] == f"personal_{space['created_by']}":
            raise HTTPException(400, "auto-title only applies to personal sessions")
        if (
            task["status"] == "cancelled"
            and not conn.execute("select 1 from message where task_id = %s limit 1", (task_id,)).fetchone()
        ):
            return {"updated": False, "space_id": space["space_id"], "name": space["name"]}
        row = conn.execute(
            """update space
                   set name = %s, title_customized = true, title_source = 'auto'
                   where space_id = %s
                     and kind = 'personal'
                     and space_id <> 'personal_' || created_by
                     and archived_at is null
                     and ((not title_customized and title_source in ('default', 'pending'))
                          or title_source = 'fallback')
                   returning space_id, name, current_epoch""",
            (cleaned, space["space_id"]),
        ).fetchone()
        if not row:
            return {"updated": False, "space_id": space["space_id"], "name": space["name"]}
        hub.publish_space_event(space["space_id"], "renamed", epoch=int(row["current_epoch"]), conn=conn)
        return {"updated": True, "space_id": row["space_id"], "name": row["name"]}


def add_lifecycle_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/status")
    def set_status(task_id: str, body: StatusIn, _=AppCaller) -> dict:
        return _set_status(task_id, body, db)

    @router.post("/v1/tasks/stopped")
    def stopped(body: StoppedIn, _=AppCaller) -> dict:
        """Which of these runs somebody stopped, and how many seconds ago, so the agents can end what still goes on."""
        with db.tx() as conn:
            rows = conn.execute(
                """select task_id, extract(epoch from now() - coalesce(ended_at, now()))::float as ago
                   from task where task_id = any(%s) and status = 'cancelled'""",
                (body.task_ids,),
            ).fetchall()
        return {"stopped": {r["task_id"]: r["ago"] for r in rows}}

    @router.post("/v1/tasks/at-work")
    def at_work(body: AtWorkIn, _=_AGENTS) -> dict:
        """The runs that should have a workflow by now, so the agents can tell which have lost theirs. One that is still
        being started isn't among them: its launch is handed out again."""
        with db.tx() as conn:
            rows = conn.execute(
                f"""select t.task_id from task t
                    where t.task_id > %(after)s and {_SHOULD_HAVE_WORKFLOW} order by t.task_id limit %(limit)s""",
                {"after": body.after, "limit": body.limit, "age": UNSTARTED_SECONDS},
            ).fetchall()
        return {"task_ids": [r["task_id"] for r in rows]}

    @router.post("/v1/tasks/lost")
    def lost(body: RunIdsIn, _=_AGENTS) -> dict:
        """End the runs whose workflow is gone from Temporal, or over without having told us."""
        return _lost(body, db)

    @router.post("/v1/tasks/{task_id}/reopen")
    def reopen(task_id: str, _=_AGENTS_WORKER_OR_CORE) -> dict:
        """Put a subagent that is done back to work, for a follow-up from its lead: same task, scope and Python session.

        Only while its run goes on. One that was cancelled stays so, as someone stopped it."""
        return _reopen(task_id, db)

    @router.post("/v1/tasks/{task_id}/auto-title")
    def set_auto_title(task_id: str, body: AutoTitleIn, _=_AGENTS_WORKER_OR_CORE) -> dict:
        """Apply a solo-LLM-generated title to an untitled personal session; never overwrites a manual rename."""
        return _set_auto_title(task_id, body, db)
