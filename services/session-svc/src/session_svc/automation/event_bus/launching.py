from __future__ import annotations

import logging

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.automation.event_bus.matching import (
    MAX_LAUNCH_ATTEMPTS,
    MAX_LAUNCH_DELAY_SECONDS,
    _event_pattern_matches,
    _match_rules_pass,
)
from session_svc.automation.scheduler.principals import ensure_scheduler_principal
from session_svc.spaces.epochs import epoch_info

log = logging.getLogger("conclave.event_bus")


def _name_event(conn, row: dict, ev: dict) -> str:
    """The id a run names this event by. An event of the room gets one the first time a trigger matches it, and from
    then on it is kept (``events.prune``)."""
    if not row.get("bus_event_id"):
        row["bus_event_id"] = conn.execute(
            "update domain_event set bus_event_id = coalesce(bus_event_id, %s) where event_id = %s returning bus_event_id",
            (new_id("bev"), row["event_id"]),
        ).fetchone()["bus_event_id"]
    ev["bus_event_id"] = row["bus_event_id"]
    return row["bus_event_id"]


def _can_trigger_fire_for_event(conn, trig: dict, wf: dict, ev: dict) -> bool:
    if not _event_pattern_matches(trig.get("event_pattern") or "", ev["event_type"]):
        return False
    sf = (trig.get("source_filter") or "").strip()
    if sf and sf != ev["source_id"]:
        return False
    wf_space = wf.get("space_id")
    if not wf_space:
        return False
    causation = str(ev.get("causation_id") or "")
    if causation.startswith(f"wf:{wf['workflow_id']}:"):
        return False
    if (
        ev["event_type"] == "workflow.completed"
        and (ev.get("payload") or {}).get("workflow_id") == wf["workflow_id"]
    ):
        return False

    sp = conn.execute(
        "select space_id, kind, division_id, current_epoch from space where space_id = %s",
        (wf_space,),
    ).fetchone()
    if not sp:
        return False
    eff_div_id = sp.get("division_id") or wf.get("division_id")

    ev_space = ev.get("space_id")
    if ev_space and ev_space != wf_space:
        return False

    if ev.get("principal_id") and not ev_space:
        if wf["scope"] != "user" or wf.get("owner_principal_id") != ev["principal_id"]:
            return False
    elif (
        ev.get("principal_id")
        and wf["scope"] == "user"
        and wf.get("owner_principal_id") != ev["principal_id"]
    ):
        return False

    if ev["source_id"] not in ("internal", "agent"):
        src = conn.execute(
            "select division_id, allowed_spaces, enabled from event_source where source_id = %s",
            (ev["source_id"],),
        ).fetchone()
        if not src or not src.get("enabled"):
            return False
        if src["allowed_spaces"] and wf_space not in src["allowed_spaces"]:
            return False
        if src["division_id"] and eff_div_id != src["division_id"]:
            return False

    ev_labels = list(ev.get("label_ids") or [])
    if ev_labels:
        ep = epoch_info(conn, sp["space_id"], sp["current_epoch"])
        if not ep or not label_set_readable(ev_labels, set(ep["permitted_label_ids"])):
            return False

    event_doc = {
        "source_id": ev["source_id"],
        "event_type": ev["event_type"],
        "subject_ref": ev["subject_ref"],
        "space_id": ev["space_id"],
        "principal_id": ev["principal_id"],
        "trust_level": ev["trust_level"],
        "payload": ev.get("payload") or {},
    }
    return _match_rules_pass(trig.get("match_rules") or {}, event_doc)


def _check_trigger_limits(conn, trig: dict, wf_id: str) -> str | None:
    """Return a skip reason if trigger rate or concurrency limits disallow launching right now, else None."""
    recent = conn.execute(
        """select count(*)::int as n from workflow_run
           where trigger_id = %s and started_at >= now() - interval '1 hour'
             and status <> 'skipped'""",
        (trig["trigger_id"],),
    ).fetchone()["n"]
    if recent >= int(trig.get("max_runs_per_hour") or 12):
        return "rate_limit_exceeded"
    mode = trig.get("concurrency_mode") or "coalesce"
    if mode in ("coalesce", "drop"):
        active = conn.execute(
            """select 1 from workflow_run
               where workflow_id = %s and status in ('queued', 'running') limit 1""",
            (wf_id,),
        ).fetchone()
        if active:
            return "coalesce_active" if mode == "coalesce" else "dropped_active_run"
    return None


def _record_skipped_run(
    conn,
    wf: dict,
    *,
    trigger_id: str | None,
    trigger_kind: str,
    event_ids: list[str],
    reason: str,
    status: str = "skipped",
) -> None:
    space_id = wf.get("space_id")
    requested_by = wf.get("owner_principal_id") or (f"svc:space:{space_id}" if space_id else None)
    if not space_id or not requested_by:
        return
    if not conn.execute("select 1 from principal where principal_id = %s", (requested_by,)).fetchone():
        return
    conn.execute(
        """insert into workflow_run (
             run_id, workflow_id, workflow_version, trigger_id, trigger_kind, space_id,
             requested_by, event_ids, status, error, completed_at
           )
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())""",
        (
            new_id("wfr"),
            wf["workflow_id"],
            int(wf.get("version") or 1),
            trigger_id,
            trigger_kind,
            space_id,
            requested_by,
            event_ids,
            status,
            reason[:300],
        ),
    )


def _record_failed_run(
    conn, wf: dict, *, trigger_id: str, trigger_kind: str, event_ids: list[str], reason: str
) -> None:
    """Show in the workflow's history that a trigger fired and nothing could be started."""
    try:
        with conn.transaction():
            if not wf.get("owner_principal_id"):
                space = conn.execute("select * from space where space_id = %s", (wf["space_id"],)).fetchone()
                if space:
                    ensure_scheduler_principal(
                        conn, space["space_id"], space.get("division_id"), space.get("barriers")
                    )
            _record_skipped_run(
                conn,
                wf,
                trigger_id=trigger_id,
                trigger_kind=trigger_kind,
                event_ids=event_ids,
                reason=reason,
                status="failed",
            )
    except Exception:
        log.exception("could not record the failed launch of workflow %s", wf["workflow_id"])


def _parent_trace(conn, event_ids: list[str]):
    parent_row = (
        conn.execute(
            """select trace_id, traceparent from domain_event
               where bus_event_id = any(%s) and traceparent is not null
               order by event_id desc limit 1""",
            (event_ids,),
        ).fetchone()
        if event_ids
        else None
    )
    parent_carrier = (
        {"traceparent": parent_row["traceparent"]} if parent_row and parent_row.get("traceparent") else None
    )
    return parent_row, parent_carrier


def _join_waiting_run(
    conn,
    trigger_id: str,
    trigger_kind: str,
    event_ids: list[str],
    chain_depth: int,
    untrusted: bool,
    wf,
    parent_row,
) -> None:
    from conclave_db import set_tx_trace_context

    from session_svc.automation.workflows.runs import launch_workflow_run

    if parent_row:
        set_tx_trace_context(
            conn,
            trace_id=parent_row.get("trace_id"),
            traceparent=parent_row.get("traceparent"),
        )
    launch_workflow_run(
        conn,
        wf,
        trigger_id=trigger_id,
        trigger_kind=trigger_kind,
        event_ids=event_ids,
        chain_depth=chain_depth,
        untrusted=untrusted,
    )


def _record_failed_launch(
    conn, trigger_id: str, trigger_kind: str, event_ids: list[str], wf, parent_row, exc
) -> None:
    from conclave_db import set_tx_trace_context

    if parent_row:
        set_tx_trace_context(
            conn,
            trace_id=parent_row.get("trace_id"),
            traceparent=parent_row.get("traceparent"),
        )
    _record_failed_run(
        conn,
        wf,
        trigger_id=trigger_id,
        trigger_kind=trigger_kind,
        event_ids=event_ids,
        reason=str(exc.detail),
    )


def _launch_claimed_event(
    conn,
    workflow_id: str,
    trigger_id: str,
    trigger_kind: str,
    event_ids: list[str],
    chain_depth: int,
    untrusted: bool,
    attempts: int,
    wf,
) -> bool:
    from contextlib import nullcontext

    from conclave_db import set_tx_trace_context
    from conclave_telemetry import current_trace_headers, current_trace_id, with_extracted_context

    parent_row, parent_carrier = _parent_trace(conn, event_ids)
    try:
        with (
            with_extracted_context(parent_carrier) if parent_carrier else nullcontext(),
            conn.transaction(),
        ):
            _join_waiting_run(
                conn, trigger_id, trigger_kind, event_ids, chain_depth, untrusted, wf, parent_row
            )
        return True
    except HTTPException as exc:
        if exc.status_code < 500 and exc.status_code != 429:
            log.warning("workflow %s can't run: %s", workflow_id, exc.detail)
            with with_extracted_context(parent_carrier) if parent_carrier else nullcontext():
                _record_failed_launch(conn, trigger_id, trigger_kind, event_ids, wf, parent_row, exc)
            return False
        error: Exception = exc
    except Exception as exc:
        error = exc
    finally:
        if parent_row:
            outer_tid = current_trace_id()
            outer_hdrs = current_trace_headers() if outer_tid else {}
            set_tx_trace_context(
                conn,
                trace_id=outer_tid or "",
                traceparent=outer_hdrs.get("traceparent", ""),
            )
    if attempts + 1 >= MAX_LAUNCH_ATTEMPTS:
        log.error(
            "giving up on launching workflow %s for trigger %s", workflow_id, trigger_id, exc_info=error
        )
        _record_failed_run(
            conn,
            wf,
            trigger_id=trigger_id,
            trigger_kind=trigger_kind,
            event_ids=event_ids,
            reason="it could not be started",
        )
        return False
    log.warning(
        "could not launch workflow %s for trigger %s; it is tried again",
        workflow_id,
        trigger_id,
        exc_info=error,
    )
    delay = min(MAX_LAUNCH_DELAY_SECONDS, 15 * 2 ** min(attempts, 10))
    _enqueue_batch(conn, trigger_id, event_ids, chain_depth, untrusted, delay, attempts=attempts + 1)
    return False


def _launch(
    conn,
    workflow_id: str,
    *,
    trigger_id: str,
    trigger_kind: str,
    event_ids: list[str],
    chain_depth: int,
    untrusted: bool,
    attempts: int = 0,
) -> bool:
    """Queue the run a trigger asks for. What cannot work (the room is archived, the owner left it) is shown as a failed
    run. After any other error the trigger's batch tries again later, so nothing that fired is lost."""

    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s and enabled = true", (workflow_id,)
    ).fetchone()
    if not wf:
        return False
    from session_svc.features.evaluation import is_feature_enabled

    wf_actor = wf.get("owner_id") or wf.get("created_by") or "system"
    if not is_feature_enabled(conn, "workflows", wf_actor, space_id=wf.get("space_id")):
        _record_skipped_run(
            conn,
            wf,
            trigger_id=trigger_id,
            trigger_kind=trigger_kind,
            event_ids=event_ids,
            reason="Autonomous workflows are disabled by feature flag policy",
        )
        return False
    return _launch_claimed_event(
        conn, workflow_id, trigger_id, trigger_kind, event_ids, chain_depth, untrusted, attempts, wf
    )


def _enqueue_batch(
    conn,
    trigger_id: str,
    event_ids: list[str],
    chain_depth: int,
    untrusted: bool,
    delay_secs: int,
    *,
    attempts: int = 0,
) -> None:
    """Add events to the trigger's waiting batch, or start one. The batch is the trigger's own `batch_*` columns, and
    one is waiting while `batch_due_at` is set. A batch that is already waiting keeps its time."""
    conn.execute(
        """
        update workflow_trigger
          set batch_event_ids = case when batch_due_at is null then %(ids)s::text[] else (
                select coalesce(array_agg(distinct x), '{}') from unnest(batch_event_ids || %(ids)s::text[]) as x
              ) end,
              batch_max_chain_depth = case when batch_due_at is null then %(depth)s
                                           else greatest(batch_max_chain_depth, %(depth)s) end,
              batch_untrusted = case when batch_due_at is null then %(untrusted)s else batch_untrusted or %(untrusted)s end,
              batch_attempts = case when batch_due_at is null then %(attempts)s else greatest(batch_attempts, %(attempts)s) end,
              batch_due_at = coalesce(batch_due_at, now() + make_interval(secs => %(delay)s)),
              batch_updated_at = now()
        where trigger_id = %(trigger)s
        """,
        {
            "trigger": trigger_id,
            "ids": event_ids,
            "depth": chain_depth,
            "untrusted": untrusted,
            "attempts": attempts,
            "delay": delay_secs,
        },
    )
