from __future__ import annotations

import json
import logging

from session_svc.automation.events import draining, emitting, pruning
from session_svc.automation.jobs import periodic
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.tasks.launches.outcomes import MAX_HANDLE_ATTEMPTS, Outcome, _handle

log = logging.getLogger("conclave.launches")


def _fail_launch(conn, row: dict, error: str) -> None:
    conn.execute(
        "update agent_launch set status = 'failed', error = %s where launch_id = %s",
        (error[:500], row["launch_id"]),
    )
    outcome = Outcome(
        purpose=row["purpose"],
        purpose_ref=row["purpose_ref"],
        status="failed",
        space_id=row["space_id"],
        requested_by=row["requested_by"],
        task_id=row.get("task_id"),
        launch_id=row["launch_id"],
        error=error,
    )
    try:
        with conn.transaction():
            _handle(conn, outcome)
    except Exception as exc:
        event_id = emitting.emit(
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
        attempts, status = draining.record_failure(
            conn, "launch-outcomes", event_id, exc, max_attempts=MAX_HANDLE_ATTEMPTS
        )
        log.exception(
            "result handler failed for launch %s (purpose=%s ref=%s task=%s space=%s, attempt %d/%d -> %s)",
            row["launch_id"],
            row["purpose"],
            row["purpose_ref"],
            row.get("task_id"),
            row["space_id"],
            attempts,
            MAX_HANDLE_ATTEMPTS,
            status,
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
                t["task_id"],
                t["purpose"],
                t["purpose_ref"],
                t["space_id"],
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

    draining.consume(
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
    return pruning.prune(conn)
