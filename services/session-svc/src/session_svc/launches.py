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
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any, Literal

import jsonschema
from conclave_db import Database, set_tx_trace_context
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_service import new_id, require_caller_roles
from conclave_telemetry import current_trace_headers, current_trace_id, log_event, with_extracted_context
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import events
from .epochs import epoch_info
from .helpers import _close_children, _context_label_set
from .jobs import periodic
from .live import hub

log = logging.getLogger("conclave.launches")

AgentsCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)
RECLAIM_SECONDS = 120
MAX_ATTEMPTS = 3  # to start a run that Temporal refuses
# A start that failed because something was away is tried for a day, so an outage delays runs and doesn't lose them.
START_WINDOW_SECONDS = 24 * 3600
MAX_START_DELAY_SECONDS = 300
MAX_HANDLE_ATTEMPTS = events.MAX_EVENT_ATTEMPTS  # to hand its result to the feature that asked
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
    launch_id: str | None = None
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
    budget_ms: int | None = None,
    extra_spec: dict[str, Any] | None = None,
    delay_seconds: float = 0,
) -> str:
    """Queue one agent run that must answer with JSON matching ``result_schema`` (a JSON schema for an object).

    ``requested_by`` must be a person in the space, or the space's own service account: the run gets exactly their
    space's access. Returns the launch id.
    """
    if purpose in ("chat", "unstarted"):
        raise ValueError(f"a queued run can't have the purpose {purpose!r}")
    if result_schema.get("type") != "object" or len(json.dumps(result_schema)) > MAX_SCHEMA_BYTES:
        raise ValueError("result_schema must describe an object and stay under 40 KB")
    jsonschema.Draft202012Validator.check_schema(result_schema)
    spec = {
        **(extra_spec or {}),
        "allowed_tools": allowed_tools,
        "source_artifact_ids": source_artifact_ids or [],
        "model_id": model_id,
        "thinking_level": thinking_level,
        **({"budget_ms": int(budget_ms)} if budget_ms is not None and budget_ms > 0 else {}),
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


def enqueue_workflow_run(
    conn,
    *,
    space_id: str,
    requested_by: str,
    role: str,
    prompt: str,
    purpose_ref: str,
    group_key: str,
    group_limit: int = 1,
    allowed_tools: list[str] | None = None,
    model_id: str | None = None,
    thinking_level: str | None = None,
    untrusted: bool = False,
    event_label_ids: list[int] | None = None,
    workflow_id: str | None = None,
    chain_depth: int = 0,
    delay_seconds: float = 0,
) -> str:
    """Queue an autonomous workflow agent run (full interactive tool access, approvals, persistent state, no fixed JSON schema)."""
    spec = {
        "allowed_tools": allowed_tools,
        "source_artifact_ids": [],
        "model_id": model_id,
        "thinking_level": thinking_level,
        "untrusted": bool(untrusted),
        "event_label_ids": sorted({int(x) for x in (event_label_ids or [])}),
        "workflow_id": workflow_id,
        "chain_depth": int(chain_depth),
    }
    launch_id = new_id("lnc")
    conn.execute(
        """insert into agent_launch
             (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, result_schema, spec, group_key,
              group_limit, not_before)
           values (%s, %s, %s, %s, %s, 'workflow', %s, null, %s, %s, %s, now() + make_interval(secs => %s))""",
        (
            launch_id,
            space_id,
            requested_by,
            role,
            prompt,
            purpose_ref,
            json.dumps(spec),
            group_key,
            group_limit,
            delay_seconds,
        ),
    )
    return launch_id


@on_result("workflow")
def _handle_workflow_outcome(conn, outcome: Outcome) -> None:
    """Finalize workflow_run when a launch fails before task creation or a task fails/cancels without delivering."""
    if outcome.status == "done":
        return
    err = (outcome.error or "workflow run failed")[:500]
    if outcome.purpose_ref:
        conn.execute(
            """update workflow_run
               set status = %s, error = case when %s <> '' then %s else error end, completed_at = now()
               where run_id = %s and status in ('queued', 'running')""",
            (outcome.status, err, err, outcome.purpose_ref),
        )


def cancel_runs(conn, *, group_key: str | None = None, purpose_ref: str | None = None) -> list[str]:
    """Drop queued runs and cancel claimed or running ones. A cancelled agent is refused its next tool and stops."""
    if (group_key is None) == (purpose_ref is None):
        raise ValueError("give either group_key or purpose_ref")
    column, value = ("group_key", group_key) if group_key is not None else ("purpose_ref", purpose_ref)
    cancelled_launches = conn.execute(
        f"update agent_launch set status = 'cancelled' where {column} = %s and status in ('queued', 'claimed', 'started') returning launch_id, purpose, purpose_ref",
        (value,),
    ).fetchall()
    # Finalize any queued/running workflow_run rows whose launches were cancelled so workflows never wedge (M5).
    wf_run_ids = [r["purpose_ref"] for r in cancelled_launches if r["purpose"] == "workflow" and r.get("purpose_ref")]
    if wf_run_ids:
        conn.execute(
            "update workflow_run set status = 'cancelled', completed_at = now() where run_id = any(%s) and status in ('queued', 'running')",
            (wf_run_ids,),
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
    outcome = Outcome(
        purpose=row["purpose"], purpose_ref=row["purpose_ref"], status="failed", space_id=row["space_id"],
        requested_by=row["requested_by"], task_id=row.get("task_id"), launch_id=row["launch_id"], error=error,
    )
    try:
        with conn.transaction():
            _handle(conn, outcome)
    except Exception as exc:
        event_id = events.emit(
            conn,
            "launch.failed",
            ref_id=row["launch_id"],
            space_id=row["space_id"],
            actor=row["requested_by"],
            payload={
                "purpose": row["purpose"],
                "purpose_ref": row["purpose_ref"],
                "task_id": row.get("task_id"),
                "error": error[:500],
            },
        )
        attempts, status = events.record_failure(conn, "launch-outcomes", event_id, exc, max_attempts=MAX_HANDLE_ATTEMPTS)
        log.exception(
            "result handler failed for launch %s (purpose=%s ref=%s task=%s space=%s, attempt %d/%d -> %s)",
            row["launch_id"], row["purpose"], row["purpose_ref"], row.get("task_id"), row["space_id"],
            attempts, MAX_HANDLE_ATTEMPTS, status,
        )


def _outcome_from_event(conn, e: dict) -> Outcome | None:
    p = e["payload"] or {}
    if e["kind"] == "launch.failed":
        purpose = p.get("purpose")
        if purpose in (None, "chat", "unstarted"):
            return None
        return Outcome(
            purpose=purpose,
            purpose_ref=p.get("purpose_ref") or "",
            status="failed",
            space_id=e["space_id"] or "",
            requested_by=e["actor"] or "",
            task_id=p.get("task_id"),
            launch_id=e["ref_id"],
            error=p.get("error") or "the run failed",
        )
    if p.get("purpose") in (None, "chat", "unstarted"):
        return None
    if p.get("status") == "done" and not e.get("_retry"):
        return None
    t = conn.execute("select * from task where task_id = %s", (e["ref_id"],)).fetchone()
    if not t or t["purpose"] in (None, "chat", "unstarted"):
        return None
    if t["status"] == "done":
        return Outcome(
            purpose=t["purpose"],
            purpose_ref=t["purpose_ref"] or "",
            status="done",
            space_id=t["space_id"],
            requested_by=t["requested_by"],
            task_id=t["task_id"],
            epoch=t["epoch"],
            result=t["result"],
            label_ids=sorted(_context_label_set(conn, t)),
            usage=t["usage"] or {},
        )
    detail = t["result"].get("error") if isinstance(t["result"], dict) else None
    return Outcome(
        purpose=t["purpose"],
        purpose_ref=t["purpose_ref"] or "",
        status=t["status"],
        space_id=t["space_id"],
        requested_by=t["requested_by"],
        task_id=t["task_id"],
        epoch=t["epoch"],
        error=detail or ("the run was cancelled" if t["status"] == "cancelled" else "the run failed"),
        usage=t["usage"] or {},
    )


def _give_up_outcome(conn, e: dict, exc: BaseException) -> None:
    err = f"result handler failed: {type(exc).__name__}: {exc}"[:500]
    if e["kind"] == "launch.failed":
        conn.execute(
            "update agent_launch set status = 'failed', error = coalesce(error, %s) where launch_id = %s",
            (err, e["ref_id"]),
        )
        return
    # The launch before its task, in the same order as everywhere else.
    conn.execute("select 1 from agent_launch where task_id = %s for update", (e["ref_id"],)).fetchall()
    t = conn.execute("select * from task where task_id = %s for update", (e["ref_id"],)).fetchone()
    if not t or t["purpose"] in (None, "chat", "unstarted"):
        return
    conn.execute(
        "update agent_launch set status = 'failed', error = %s where task_id = %s and status <> 'cancelled'",
        (err, t["task_id"]),
    )
    if t["status"] == "done":
        conn.execute(
            "update task set status = 'failed', result = %s where task_id = %s",
            (json.dumps({"error": "could not process result"}), t["task_id"]),
        )
        fallback = Outcome(
            purpose=t["purpose"],
            purpose_ref=t["purpose_ref"] or "",
            status="failed",
            space_id=t["space_id"],
            requested_by=t["requested_by"],
            task_id=t["task_id"],
            epoch=t["epoch"],
            error="could not process result",
            usage=t["usage"] or {},
        )
        try:
            with conn.transaction():
                _handle(conn, fallback)
        except Exception:
            log.exception(
                "fallback failure handler failed for task %s (purpose=%s ref=%s space=%s)",
                t["task_id"], t["purpose"], t["purpose_ref"], t["space_id"],
            )


@periodic("launch-outcomes", seconds=2)
def _report_unfinished(conn) -> int:
    """Tell features about runs that ended without a result or whose result handler needs retry."""
    n = 0

    def _one(c, e: dict) -> None:
        nonlocal n
        outcome = _outcome_from_event(c, e)
        if outcome is None:
            return
        _handle(c, outcome)
        n += 1

    events.consume(
        conn,
        "launch-outcomes",
        _one,
        kinds={"task.finished"},
        max_attempts=MAX_HANDLE_ATTEMPTS,
        on_give_up=_give_up_outcome,
    )
    return n


@periodic("prune-events", seconds=3600)
def _prune_events(conn) -> int:
    return events.prune(conn)


class _RoomBusy(Exception):
    """As many workflows as may run at once in the room are at work; this one waits."""


class ClaimIn(BaseModel):
    limit: int = Field(default=4, ge=1, le=20)
    # False while Temporal is away: queued runs keep waiting. A question from Teams is handed out all the same,
    # so the person who asked hears that it couldn't start.
    queued: bool = True


class LaunchFailedIn(BaseModel):
    error: str = "could not start"
    # Starting this very run was refused, so trying for long is of no use.
    refused: bool = False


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
            # Exclude tasks currently parked on an open human approval so parked workflow runs cannot
            # exhaust the firm-wide background execution ceiling (H5).
            running = conn.execute(
                """select count(*)::int as n from task t
                   where t.purpose <> 'chat' and t.parent_task_id is null and t.status = 'running'
                     and not exists (
                       select 1 from approval a where a.task_id = t.task_id and a.status = 'pending'
                     )"""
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
            room = min(body.limit - len(out), ceiling - running) if body.queued else 0
            busy: set[str] = set()  # rooms with no place for another workflow; theirs stay queued, in order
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
                        and not (l.purpose = 'workflow' and l.space_id = any(%s))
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
                    (list(busy), room),
                ).fetchall()
                if not rows:
                    break
                again = False
                for row in rows:
                    spec = row["spec"]
                    parent_carrier = {"traceparent": row["traceparent"]} if row.get("traceparent") else {}
                    try:
                        with (
                            with_extracted_context(parent_carrier) if parent_carrier else nullcontext(),
                            conn.transaction(),
                        ):
                            if parent_carrier:
                                set_tx_trace_context(
                                    conn,
                                    trace_id=row.get("trace_id"),
                                    traceparent=row.get("traceparent"),
                                )
                            if row["purpose"] == "workflow":
                                # Verify workflow_run & enabled workflow_agent still exist so deleted/paused
                                # workflows can NEVER claim and run as plain lead tasks (M5).
                                wfr = conn.execute(
                                    """select r.run_id, w.enabled, w.space_id
                                       from workflow_run r join workflow_agent w using (workflow_id)
                                       where r.run_id = %s and r.status = 'queued'""",
                                    (row["purpose_ref"],),
                                ).fetchone()
                                if not wfr or not wfr["enabled"]:
                                    raise HTTPException(409, "workflow was deleted or paused before start")
                                space_active = conn.execute(
                                    """select count(*)::int as n from task t
                                       where t.space_id = %s and t.purpose = 'workflow' and t.status = 'running'
                                         and t.parent_task_id is null
                                         and not exists (
                                           select 1 from approval a where a.task_id = t.task_id and a.status = 'pending'
                                         )""",
                                    (row["space_id"],),
                                ).fetchone()["n"]
                                if space_active >= 3:
                                    raise _RoomBusy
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
                                prompt=row["prompt"] if row["purpose"] in ("workflow", "chat") else None,
                            )
                            if row["purpose"] == "workflow":
                                ev_lids = [int(x) for x in (spec.get("event_label_ids") or [])]
                                ep_row = epoch_info(conn, task["space_id"], int(task["epoch"]))
                                if ev_lids and (
                                    not ep_row or not label_set_readable(ev_lids, set(ep_row["permitted_label_ids"]))
                                ):
                                    raise HTTPException(403, "triggering event labels exceed target space epoch")
                                if spec.get("untrusted") or ev_lids:
                                    taint_lids = ev_lids or [int(intern_label(conn, Label()))]
                                    # "bus_event" is what this evidence has always been called in the read log;
                                    # the events themselves are rows of domain_event.
                                    for idx, lid in enumerate(sorted(set(taint_lids))):
                                        conn.execute(
                                            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                                               values (%s, %s, %s, 'event_bus', %s, %s)""",
                                            (
                                                task["task_id"],
                                                task["root_task_id"],
                                                lid,
                                                row["purpose_ref"] or row["launch_id"],
                                                json.dumps({"kind": "bus_event", "untrusted": bool(spec.get("untrusted"))})
                                                if idx == 0
                                                else "{}",
                                            ),
                                        )
                                conn.execute(
                                    "update workflow_run set task_id = %s, epoch = %s, status = 'running' where run_id = %s",
                                    (task["task_id"], int(task["epoch"]), row["purpose_ref"]),
                                )
                            elif spec.get("source_taint_label_ids"):
                                src_lids = sorted({int(x) for x in (spec.get("source_taint_label_ids") or [])})
                                ep_row = epoch_info(conn, task["space_id"], int(task["epoch"]))
                                if src_lids and (
                                    not ep_row or not label_set_readable(src_lids, set(ep_row["permitted_label_ids"]))
                                ):
                                    raise HTTPException(403, "source labels exceed target space epoch")
                                for lid in src_lids:
                                    conn.execute(
                                        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                                           values (%s, %s, %s, 'conclave', %s, %s)""",
                                        (
                                            task["task_id"],
                                            task["root_task_id"],
                                            lid,
                                            row["purpose_ref"] or row["launch_id"],
                                            json.dumps({"kind": "source_taint"}),
                                        ),
                                    )
                            conn.execute(
                                """update agent_launch set status = 'claimed', claimed_at = now(), attempts = attempts + 1, task_id = %s
                                   where launch_id = %s""",
                                (task["task_id"], row["launch_id"]),
                            )
                            log_event(
                                log,
                                logging.INFO,
                                "launch.claimed",
                                f"claimed launch {row['launch_id']} for task {task['task_id']}",
                                launch_id=row["launch_id"],
                                task_id=task["task_id"],
                                space_id=row["space_id"],
                            )
                    except _RoomBusy:
                        busy.add(row["space_id"])
                        again = True
                        continue
                    except HTTPException as exc:
                        # Savepoint rollback cleared transaction-local GUCs; re-bind the launch's
                        # originating trace so failure state & audit events keep their true trace_id.
                        with with_extracted_context(parent_carrier) if parent_carrier else nullcontext():
                            if parent_carrier:
                                set_tx_trace_context(
                                    conn,
                                    trace_id=row.get("trace_id"),
                                    traceparent=row.get("traceparent"),
                                )
                            _fail_launch(conn, row, str(exc.detail))
                        again = True
                        continue
                    finally:
                        if parent_carrier:
                            outer_tid = current_trace_id()
                            outer_hdrs = current_trace_headers() if outer_tid else {}
                            set_tx_trace_context(
                                conn,
                                trace_id=outer_tid or "",
                                traceparent=outer_hdrs.get("traceparent", ""),
                            )
                    out.append(_run_spec(row, task["task_id"]))
                    room -= 1
                if not again:
                    break
        return out

    def _run_spec(row: dict, task_id: str) -> dict:
        out: dict[str, Any] = {
            "launch_id": row["launch_id"],
            "task_id": task_id,
            "prompt": row["prompt"],
            "model_id": row["spec"].get("model_id"),
            "thinking_level": row["spec"].get("thinking_level"),
        }
        if row["spec"].get("budget_ms") is not None:
            out["budget_ms"] = int(row["spec"]["budget_ms"])
        if row.get("traceparent"):
            out["traceparent"] = row["traceparent"]
        return out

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
            quick = body.refused or row["purpose"] == "chat"  # someone is waiting for the answer to a question
            if row["too_old"] or (quick and row["attempts"] >= MAX_ATTEMPTS):
                _fail_launch(conn, row, body.error)
                return {"ok": True, "retry": False}
            conn.execute(
                """update agent_launch set status = 'queued', claimed_at = null, error = %s,
                          not_before = now() + make_interval(secs => %s) where launch_id = %s""",
                (body.error[:500], min(MAX_START_DELAY_SECONDS, 15 * row["attempts"]), launch_id),
            )
            if row["purpose"] == "workflow":  # the next claim takes only a run that is still waiting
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
            _close_children(conn, task_id)
            hub.clear_task(task["space_id"], task_id, task["epoch"], terminal=True, conn=conn)
            if not error:  # failures reach the handler through the launch-outcomes job, like every other bad ending
                outcome = Outcome(
                    purpose=task["purpose"], purpose_ref=task["purpose_ref"] or "", status="done",
                    space_id=task["space_id"], requested_by=task["requested_by"], task_id=task_id,
                    epoch=task["epoch"], result=body.result, label_ids=labels, usage=body.usage or {},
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
                        else events.emit(
                            conn,
                            "task.finished",
                            ref_id=task_id,
                            space_id=task["space_id"],
                            epoch=task["epoch"],
                            actor=task["requested_by"],
                            payload={"status": "done", "purpose": task["purpose"], "purpose_ref": task["purpose_ref"]},
                        )
                    )
                    attempts, fail_status = events.record_failure(
                        conn, "launch-outcomes", event_id, exc, max_attempts=MAX_HANDLE_ATTEMPTS
                    )
                    log.exception(
                        "result handler failed for task %s (purpose=%s ref=%s space=%s, attempt %d/%d -> %s)",
                        task_id, task["purpose"], task["purpose_ref"], task["space_id"],
                        attempts, MAX_HANDLE_ATTEMPTS, fail_status,
                    )
        return {"ok": not error, "status": status, "error": error}

    return router
