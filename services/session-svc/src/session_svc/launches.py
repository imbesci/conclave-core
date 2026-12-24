"""Agent work that a feature starts, rather than a person in a chat.

A feature calls ``enqueue_run`` with a prompt, a JSON schema for the answer and a ``purpose``. The agents service claims
queued runs here, at most ``group_limit`` at a time per group, so a review grid with 500 rows never starts 500 agents.
The task runs under the same rules as any other (space epoch, labels, tool scope, token limit), but its structured
result goes to the feature's ``@on_result(purpose)`` handler instead of being posted as a message.
"""

from __future__ import annotations

import json
import logging
import os
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

import jsonschema
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import events
from .epochs import epoch_info
from .helpers import _context_label_set
from .jobs import periodic
from .live import hub

log = logging.getLogger("conclave.launches")

AgentsCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)
RECLAIM_SECONDS = 120
MAX_ATTEMPTS = 3
MAX_SCHEMA_BYTES = 40_000
MAX_RESULT_BYTES = 400_000
_CLAIM_LOCK_KEY = zlib.crc32(b"conclave.launches.claim")


@dataclass(frozen=True)
class Outcome:
    """How one background run ended. ``result`` is set only when ``status`` is ``done``."""

    purpose: str
    purpose_ref: str
    status: Literal["done", "failed", "cancelled"]
    space_id: str
    requested_by: str
    task_id: str | None = None
    epoch: int | None = None
    result: Any = None
    error: str | None = None
    label_ids: list[int] = field(default_factory=list)
    usage: dict[str, Any] = field(default_factory=dict)


_HANDLERS: dict[str, Callable[[Any, Outcome], None]] = {}


def on_result(purpose: str) -> Callable:
    """Register ``fn(conn, outcome)`` for a purpose. It must be safe to call twice for the same outcome."""

    def register(fn: Callable[[Any, Outcome], None]) -> Callable[[Any, Outcome], None]:
        _HANDLERS[purpose] = fn
        return fn

    return register


def _handle(conn, outcome: Outcome) -> None:
    fn = _HANDLERS.get(outcome.purpose)
    if fn is None:
        log.error("no result handler for purpose %s (%s)", outcome.purpose, outcome.purpose_ref)
        return
    fn(conn, outcome)


def enqueue_run(
    conn,
    *,
    space_id: str,
    requested_by: str,
    role: str,
    prompt: str,
    purpose: str,
    purpose_ref: str,
    result_schema: dict[str, Any],
    group_key: str,
    group_limit: int = 6,
    allowed_tools: list[str] | None = None,
    source_artifact_ids: list[str] | None = None,
    model_id: str | None = None,
    thinking_level: str | None = None,
    delay_seconds: float = 0,
) -> str:
    """Queue one agent run that must answer with JSON matching ``result_schema`` (a JSON schema for an object).

    ``requested_by`` must be a person in the space, or the space's own service account: the run gets exactly their
    space's access. Returns the launch id.
    """
    if purpose == "chat":
        raise ValueError("chat runs are started by a person, not queued")
    if result_schema.get("type") != "object" or len(json.dumps(result_schema)) > MAX_SCHEMA_BYTES:
        raise ValueError("result_schema must describe an object and stay under 40 KB")
    jsonschema.Draft202012Validator.check_schema(result_schema)
    spec = {
        "allowed_tools": allowed_tools,
        "source_artifact_ids": source_artifact_ids or [],
        "model_id": model_id,
        "thinking_level": thinking_level,
    }
    launch_id = new_id("lnc")
    conn.execute(
        """insert into agent_launch
             (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, result_schema, spec, group_key,
              group_limit, not_before)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now() + make_interval(secs => %s))""",
        (
            launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, json.dumps(result_schema),
            json.dumps(spec), group_key, group_limit, delay_seconds,
        ),
    )
    return launch_id


def cancel_runs(conn, *, group_key: str | None = None, purpose_ref: str | None = None) -> list[str]:
    """Drop queued runs and cancel claimed or running ones. A cancelled agent is refused its next tool and stops."""
    if (group_key is None) == (purpose_ref is None):
        raise ValueError("give either group_key or purpose_ref")
    column, value = ("group_key", group_key) if group_key is not None else ("purpose_ref", purpose_ref)
    conn.execute(
        f"update agent_launch set status = 'cancelled' where {column} = %s and status in ('queued', 'claimed', 'started')",
        (value,),
    )
    rows = conn.execute(
        f"""update task set status = 'cancelled', ended_at = now()
            where status = 'running' and root_task_id in (select task_id from agent_launch where {column} = %s and task_id is not null)
            returning task_id""",
        (value,),
    ).fetchall()
    return [r["task_id"] for r in rows]


def _fail_launch(conn, row: dict, error: str) -> None:
    conn.execute(
        "update agent_launch set status = 'failed', error = %s where launch_id = %s", (error[:500], row["launch_id"])
    )
    _handle(
        conn,
        Outcome(
            purpose=row["purpose"], purpose_ref=row["purpose_ref"], status="failed", space_id=row["space_id"],
            requested_by=row["requested_by"], task_id=row.get("task_id"), error=error,
        ),
    )


@periodic("launch-outcomes", seconds=2)
def _report_unfinished(conn) -> int:
    """Tell features about runs that ended without a result, however they ended (failed, cancelled, access revoked)."""
    n = 0
    for e in events.drain(conn, "launch-outcomes", kinds={"task.finished"}):
        p = e["payload"]
        if p.get("purpose") in (None, "chat") or p.get("status") == "done":
            continue
        t = conn.execute("select * from task where task_id = %s", (e["ref_id"],)).fetchone()
        if not t:
            continue
        detail = t["result"].get("error") if isinstance(t["result"], dict) else None
        _handle(
            conn,
            Outcome(
                purpose=t["purpose"], purpose_ref=t["purpose_ref"] or "", status=t["status"], space_id=t["space_id"],
                requested_by=t["requested_by"], task_id=t["task_id"], epoch=t["epoch"],
                error=detail or ("the run was cancelled" if t["status"] == "cancelled" else "the run failed"),
                usage=t["usage"] or {},
            ),
        )
        n += 1
    return n


@periodic("prune-events", seconds=3600)
def _prune_events(conn) -> int:
    return events.prune(conn)


class ClaimIn(BaseModel):
    limit: int = Field(default=4, ge=1, le=20)


class LaunchFailedIn(BaseModel):
    error: str = "could not start"


class ResultIn(BaseModel):
    result: dict[str, Any] | None = None
    error: str | None = None
    usage: dict[str, Any] | None = None


def build_launches_router(db: Database, create_task) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/launches/claim")
    def claim(body: ClaimIn, _=AgentsCaller) -> list[dict]:
        """Hand queued runs to the agents service, creating each task now so it gets the space's current access."""
        out: list[dict] = []
        with db.tx() as conn:
            conn.execute("select pg_advisory_xact_lock(%s)", (_CLAIM_LOCK_KEY,))
            ceiling = int(os.environ.get("CONCLAVE_BACKGROUND_MAX_RUNS", "12"))
            running = conn.execute(
                "select count(*)::int as n from task where purpose <> 'chat' and parent_task_id is null and status = 'running'"
            ).fetchone()["n"]
            # A worker that died between claiming and starting: hand out the same task again. The workflow id is
            # derived from the task id, so starting it twice is refused by Temporal.
            stale = conn.execute(
                """select l.* from agent_launch l join task t using (task_id)
                   where l.status = 'claimed' and t.status = 'running'
                     and l.claimed_at < now() - make_interval(secs => %s)
                   order by l.claimed_at limit %s for update of l for share of t skip locked""",
                (RECLAIM_SECONDS, body.limit),
            ).fetchall()
            for row in stale:
                conn.execute("update agent_launch set claimed_at = now() where launch_id = %s", (row["launch_id"],))
                out.append(_run_spec(row, row["task_id"]))
            room = min(body.limit - len(out), ceiling - running)
            while room > 0:
                rows = conn.execute(
                    """
                    with active as (
                      select g.group_key, count(*)::int as n
                      from agent_launch g join task t using (task_id)
                      where g.status in ('claimed', 'started') and t.status = 'running'
                      group by g.group_key
                    ),
                    candidates as (
                      select l.launch_id, l.group_limit, l.created_at,
                             coalesce(a.n, 0) + row_number() over (
                               partition by l.group_key order by l.created_at, l.launch_id
                             ) as ord
                      from agent_launch l
                      left join active a on a.group_key = l.group_key
                      where l.status = 'queued' and l.not_before <= now()
                        and coalesce(a.n, 0) < l.group_limit
                    )
                    select l.*
                    from candidates c
                    join agent_launch l using (launch_id)
                    join space s on s.space_id = l.space_id
                    where c.ord <= c.group_limit
                    order by c.ord, c.created_at, l.launch_id
                    for update of l skip locked
                    for no key update of s skip locked
                    limit %s
                    """,
                    (room,),
                ).fetchall()
                if not rows:
                    break
                failed_any = False
                for row in rows:
                    spec = row["spec"]
                    try:
                        with conn.transaction():
                            task = create_task(
                                conn,
                                agent_role=row["role"],
                                space_id=row["space_id"],
                                requested_by=row["requested_by"],
                                allowed_tools=spec.get("allowed_tools"),
                                source_artifact_ids=spec.get("source_artifact_ids"),
                                allow_service_requester=True,
                                purpose=row["purpose"],
                                purpose_ref=row["purpose_ref"],
                                result_schema=row["result_schema"],
                            )
                    except HTTPException as exc:
                        _fail_launch(conn, row, str(exc.detail))
                        failed_any = True
                        continue
                    conn.execute(
                        """update agent_launch set status = 'claimed', claimed_at = now(), attempts = attempts + 1, task_id = %s
                           where launch_id = %s""",
                        (task["task_id"], row["launch_id"]),
                    )
                    out.append(_run_spec(row, task["task_id"]))
                    room -= 1
                if not failed_any:
                    break
        return out

    def _run_spec(row: dict, task_id: str) -> dict:
        return {
            "launch_id": row["launch_id"],
            "task_id": task_id,
            "prompt": row["prompt"],
            "model_id": row["spec"].get("model_id"),
            "thinking_level": row["spec"].get("thinking_level"),
        }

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
                conn.execute("select status from task where task_id = %s for share", (row["task_id"],)).fetchone()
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
        """The agents service couldn't start the workflow: try again a little later, then give up."""
        with db.tx() as conn:
            row = conn.execute(
                "select * from agent_launch where launch_id = %s and status = 'claimed' for update", (launch_id,)
            ).fetchone()
            if not row:
                return {"ok": False, "retry": False}
            task = (
                conn.execute("select status from task where task_id = %s for update", (row["task_id"],)).fetchone()
                if row["task_id"]
                else None
            )
            if not task or task["status"] != "running":
                status = "cancelled" if task and task["status"] == "cancelled" else "failed"
                conn.execute("update agent_launch set status = %s where launch_id = %s", (status, launch_id))
                return {"ok": False, "retry": False}
            # Off the 'chat' path nothing was delivered yet, so close the unused task quietly.
            conn.execute("update agent_launch set task_id = null where launch_id = %s", (launch_id,))
            conn.execute(
                "update task set purpose = 'unstarted', status = 'failed', ended_at = now() where task_id = %s and status = 'running'",
                (row["task_id"],),
            )
            if row["attempts"] >= MAX_ATTEMPTS:
                _fail_launch(conn, row, body.error)
                return {"ok": True, "retry": False}
            conn.execute(
                """update agent_launch set status = 'queued', claimed_at = null, error = %s,
                          not_before = now() + make_interval(secs => %s) where launch_id = %s""",
                (body.error[:500], 15 * row["attempts"], launch_id),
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
                    log.critical("SECURITY: background task %s read labels outside its epoch; result blocked", task_id)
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
            hub.clear_task(task["space_id"], task_id, task["epoch"], terminal=True, conn=conn)
            if not error:  # failures reach the handler through the launch-outcomes job, like every other bad ending
                _handle(
                    conn,
                    Outcome(
                        purpose=task["purpose"], purpose_ref=task["purpose_ref"] or "", status="done",
                        space_id=task["space_id"], requested_by=task["requested_by"], task_id=task_id,
                        epoch=task["epoch"], result=body.result, label_ids=labels, usage=body.usage or {},
                    ),
                )
        return {"ok": not error, "status": status, "error": error}

    return router
