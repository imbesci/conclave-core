from __future__ import annotations

import json
import logging

import jsonschema
from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.automation.events import draining, emitting
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.child_tasks import _close_children
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.tasks.launches.failures import _fail_launch
from session_svc.tasks.launches.outcomes import (
    MAX_ATTEMPTS,
    MAX_HANDLE_ATTEMPTS,
    MAX_RESULT_BYTES,
    MAX_START_DELAY_SECONDS,
    START_WINDOW_SECONDS,
    AgentsCaller,
    Outcome,
    _handle,
)
from session_svc.tasks.launches.schemas import LaunchFailedIn, ResultIn

log = logging.getLogger("conclave.launches")


def add_results_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/launches/{launch_id}/started")
    def started(launch_id: str, _=AgentsCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute(
                "select launch_id, task_id from agent_launch where launch_id = %s and status = 'claimed' for update",
                (launch_id,),
            ).fetchone()
            if not row:
                return {"ok": False}
            task = (
                conn.execute(
                    "select status from task where task_id = %s for share", (row["task_id"],)
                ).fetchone()
                if row["task_id"]
                else None
            )
            if not task or task["status"] != "running":
                status = "cancelled" if task and task["status"] == "cancelled" else "failed"
                conn.execute("update agent_launch set status = %s where launch_id = %s", (status, launch_id))
                return {"ok": False}
            conn.execute("update agent_launch set status = 'started' where launch_id = %s", (launch_id,))
        return {"ok": True}

    @router.post("/v1/launches/{launch_id}/failed")
    def launch_failed(launch_id: str, body: LaunchFailedIn, _=AgentsCaller) -> dict:
        """The agents service couldn't start the workflow: try again later, and give up only after a day, or soon when
        it was refused rather than unreachable."""
        with db.tx() as conn:
            row = conn.execute(
                """select *, created_at < now() - make_interval(secs => %s) as too_old
                   from agent_launch where launch_id = %s and status = 'claimed' for update""",
                (START_WINDOW_SECONDS, launch_id),
            ).fetchone()
            if not row:
                return {"ok": False, "retry": False}
            task = (
                conn.execute(
                    "select status from task where task_id = %s for update", (row["task_id"],)
                ).fetchone()
                if row["task_id"]
                else None
            )
            if not task or task["status"] != "running":
                status = "cancelled" if task and task["status"] == "cancelled" else "failed"
                conn.execute("update agent_launch set status = %s where launch_id = %s", (status, launch_id))
                return {"ok": False, "retry": False}
            conn.execute("update agent_launch set task_id = null where launch_id = %s", (launch_id,))
            conn.execute(
                "update task set purpose = 'unstarted', status = 'failed', ended_at = now() where task_id = %s and status = 'running'",
                (row["task_id"],),
            )
            quick = body.refused or row["purpose"] == "chat"
            if row["too_old"] or (quick and row["attempts"] >= MAX_ATTEMPTS):
                _fail_launch(conn, row, body.error)
                return {"ok": True, "retry": False}
            conn.execute(
                """update agent_launch set status = 'queued', claimed_at = null, error = %s,
                          not_before = now() + make_interval(secs => %s) where launch_id = %s""",
                (body.error[:500], min(MAX_START_DELAY_SECONDS, 15 * row["attempts"]), launch_id),
            )
            if row["purpose"] == "workflow":
                conn.execute(
                    "update workflow_run set status = 'queued', task_id = null where run_id = %s and status = 'running'",
                    (row["purpose_ref"],),
                )
        return {"ok": True, "retry": True}

    @router.post("/v1/tasks/{task_id}/result")
    def submit_result(task_id: str, body: ResultIn, _=AgentsCaller) -> dict:
        """End a background run with its structured result (or an error) and hand it to the feature that asked."""
        if (body.result is None) == (body.error is None):
            raise HTTPException(400, "send either result or error")
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s for update", (task_id,)).fetchone()
            if not task or task["purpose"] == "chat" or task["parent_task_id"]:
                raise HTTPException(404, "unknown background task")
            if task["status"] != "running":
                return {"ok": False, "status": task["status"]}
            info = epoch_info(conn, task["space_id"], task["epoch"])
            if info and info["end_reason"] == "revocation":
                raise HTTPException(409, "access was revoked; the result is discarded")
            labels = sorted(_context_label_set(conn, task))
            error = body.error
            if error is None:
                if not label_set_readable(labels, set(info["permitted_label_ids"]) if info else set()):
                    log.critical(
                        "SECURITY: background task %s read labels outside its epoch; result blocked", task_id
                    )
                    error = "the result was blocked by the flow check"
                elif len(json.dumps(body.result)) > MAX_RESULT_BYTES:
                    error = "the result was too large"
                else:
                    try:
                        jsonschema.validate(body.result, task["result_schema"] or {"type": "object"})
                    except jsonschema.ValidationError as exc:
                        error = f"the result didn't match the requested format: {exc.message}"[:500]
            status = "failed" if error else "done"
            conn.execute(
                """update task set status = %s, ended_at = now(), result = %s,
                          usage = coalesce(%s::jsonb, usage) where task_id = %s""",
                (
                    status,
                    json.dumps({"error": error} if error else body.result, default=str),
                    json.dumps(body.usage, default=str) if body.usage else None,
                    task_id,
                ),
            )
            _close_children(conn, task_id)
            hub.clear_task(task["space_id"], task_id, task["epoch"], terminal=True, conn=conn)
            if not error:
                outcome = Outcome(
                    purpose=task["purpose"],
                    purpose_ref=task["purpose_ref"] or "",
                    status="done",
                    space_id=task["space_id"],
                    requested_by=task["requested_by"],
                    task_id=task_id,
                    epoch=task["epoch"],
                    result=body.result,
                    label_ids=labels,
                    usage=body.usage or {},
                )
                try:
                    with conn.transaction():
                        _handle(conn, outcome)
                except Exception as exc:
                    ev = conn.execute(
                        """select event_id from domain_event
                           where kind = 'task.finished' and ref_id = %s
                           order by event_id desc limit 1""",
                        (task_id,),
                    ).fetchone()
                    event_id = (
                        int(ev["event_id"])
                        if ev
                        else emitting.emit(
                            conn,
                            "task.finished",
                            ref_id=task_id,
                            space_id=task["space_id"],
                            epoch=task["epoch"],
                            actor=task["requested_by"],
                            payload={
                                "status": "done",
                                "purpose": task["purpose"],
                                "purpose_ref": task["purpose_ref"],
                            },
                        )
                    )
                    attempts, fail_status = draining.record_failure(
                        conn, "launch-outcomes", event_id, exc, max_attempts=MAX_HANDLE_ATTEMPTS
                    )
                    log.exception(
                        "result handler failed for task %s (purpose=%s ref=%s space=%s, attempt %d/%d -> %s)",
                        task_id,
                        task["purpose"],
                        task["purpose_ref"],
                        task["space_id"],
                        attempts,
                        MAX_HANDLE_ATTEMPTS,
                        fail_status,
                    )
        return {"ok": not error, "status": status, "error": error}
