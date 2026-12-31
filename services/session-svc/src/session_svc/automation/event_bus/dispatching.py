from __future__ import annotations

import logging
from datetime import UTC, datetime

from session_svc.automation.cron import next_cron_time
from session_svc.automation.event_bus.bus_events import as_bus_event
from session_svc.automation.event_bus.launching import (
    _can_trigger_fire_for_event,
    _check_trigger_limits,
    _enqueue_batch,
    _launch,
    _name_event,
    _record_skipped_run,
)
from session_svc.automation.event_bus.matching import _BUS_VISIBLE_KINDS, MAX_CHAIN_DEPTH
from session_svc.automation.events import draining
from session_svc.automation.jobs import periodic

log = logging.getLogger("conclave.event_bus")

DISPATCHER = "workflow-dispatcher"


CLEAR_BATCH = """batch_event_ids = '{}', batch_max_chain_depth = 0, batch_untrusted = false, batch_attempts = 0,
                 batch_due_at = null, batch_updated_at = null"""


def _dispatch_events(conn) -> int:
    """Match what is new in the stream against the enabled event triggers. Each event is tried on its own: one that
    fails is tried again later (``events.consume``) and holds up none of the others."""
    launched = 0
    triggers: list[dict] | None = None

    def _one(c, row: dict) -> None:
        nonlocal launched, triggers
        if row["kind"] not in _BUS_VISIBLE_KINDS:
            return
        ev = as_bus_event(c, row)
        chain_depth = int(ev.get("chain_depth") or 0)
        if chain_depth > MAX_CHAIN_DEPTH:
            log.warning("event %s (%s) exceeded max chain depth; skipping", row["event_id"], ev["event_type"])
            return
        if triggers is None:
            triggers = c.execute(
                """
                select t.*, w.workflow_id, w.name as wf_name, w.scope, w.owner_principal_id,
                       w.division_id, w.space_id, w.run_as, w.instructions, w.allowed_tools,
                       w.write_policy, w.approver_mode, w.output_mode, w.model_id, w.thinking_level,
                       w.token_budget, w.version as wf_version, w.enabled as wf_enabled
                from workflow_trigger t
                join workflow_agent w using (workflow_id)
                where t.kind = 'event' and t.enabled = true and w.enabled = true and w.scope <> 'template'
                """
            ).fetchall()
        is_untrusted = ev.get("trust_level") != "internal_verified"
        for trig in triggers:
            if not _can_trigger_fire_for_event(c, trig, trig, ev):
                continue
            event_ids = [_name_event(c, row, ev)]
            debounce = int(trig.get("debounce_seconds") or 0)
            if debounce > 0:
                _enqueue_batch(c, trig["trigger_id"], event_ids, chain_depth, is_untrusted, debounce)
                continue
            skip_reason = _check_trigger_limits(c, trig, trig["workflow_id"])
            if skip_reason == "coalesce_active":
                _enqueue_batch(c, trig["trigger_id"], event_ids, chain_depth, is_untrusted, 15)
                continue
            if skip_reason:
                wf_row = c.execute(
                    "select * from workflow_agent where workflow_id = %s", (trig["workflow_id"],)
                ).fetchone()
                if wf_row:
                    _record_skipped_run(
                        c,
                        wf_row,
                        trigger_id=trig["trigger_id"],
                        trigger_kind="event",
                        event_ids=event_ids,
                        reason=skip_reason,
                    )
                continue
            launched += _launch(
                c,
                trig["workflow_id"],
                trigger_id=trig["trigger_id"],
                trigger_kind="event",
                event_ids=event_ids,
                chain_depth=chain_depth,
                untrusted=is_untrusted,
            )

    draining.consume(conn, DISPATCHER, _one, kinds=_BUS_VISIBLE_KINDS, include_external=True, limit=50)
    return launched


def _launch_batches_and_crons(conn, launched, batches) -> int:
    for batch in batches:
        skip_reason = _check_trigger_limits(conn, batch, batch["workflow_id"])
        if skip_reason == "coalesce_active":
            conn.execute(
                """update workflow_trigger set batch_due_at = now() + interval '15 seconds', batch_updated_at = now()
                   where trigger_id = %s""",
                (batch["trigger_id"],),
            )
            continue
        conn.execute(
            f"update workflow_trigger set {CLEAR_BATCH} where trigger_id = %s", (batch["trigger_id"],)
        )
        if skip_reason:
            wf_row = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (batch["workflow_id"],)
            ).fetchone()
            if wf_row:
                _record_skipped_run(
                    conn,
                    wf_row,
                    trigger_id=batch["trigger_id"],
                    trigger_kind=batch["kind"],
                    event_ids=list(batch["event_ids"] or []),
                    reason=skip_reason,
                )
            continue
        launched += _launch(
            conn,
            batch["workflow_id"],
            trigger_id=batch["trigger_id"],
            trigger_kind=batch["kind"],
            event_ids=list(batch["event_ids"] or []),
            chain_depth=int(batch["max_chain_depth"] or 0),
            untrusted=bool(batch["untrusted"]),
            attempts=int(batch["attempts"]),
        )

    now = datetime.now(UTC)
    due_crons = conn.execute(
        """
        select t.* from workflow_trigger t
        join workflow_agent w using (workflow_id)
        where t.kind = 'cron' and t.enabled = true and w.enabled = true and w.scope <> 'template'
          and t.cron_expr is not null and t.next_run_at is not null and t.next_run_at <= now()
        order by t.next_run_at
        limit 25
        for update of t skip locked
        """
    ).fetchall()
    for ct in due_crons:
        try:
            nxt = next_cron_time(ct["cron_expr"], ct.get("timezone") or "America/New_York", after=now)
        except ValueError:
            conn.execute(
                "update workflow_trigger set enabled = false where trigger_id = %s", (ct["trigger_id"],)
            )
            continue
        conn.execute(
            "update workflow_trigger set next_run_at = %s, updated_at = now() where trigger_id = %s",
            (nxt, ct["trigger_id"]),
        )
        skip_reason = _check_trigger_limits(conn, ct, ct["workflow_id"])
        if skip_reason:
            wf_row = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (ct["workflow_id"],)
            ).fetchone()
            if wf_row:
                _record_skipped_run(
                    conn,
                    wf_row,
                    trigger_id=ct["trigger_id"],
                    trigger_kind="cron",
                    event_ids=[],
                    reason=skip_reason,
                )
            continue
        launched += _launch(
            conn,
            ct["workflow_id"],
            trigger_id=ct["trigger_id"],
            trigger_kind="cron",
            event_ids=[],
            chain_depth=0,
            untrusted=False,
        )

    return launched


def dispatch_event_bus(conn) -> int:
    """Match event triggers, flush due debounce batches, and fire due cron triggers."""
    launched = _dispatch_events(conn)

    batches = conn.execute(
        """
        select t.trigger_id, t.workflow_id, t.kind, t.max_runs_per_hour, t.concurrency_mode,
               t.batch_event_ids as event_ids, t.batch_max_chain_depth as max_chain_depth,
               t.batch_untrusted as untrusted, t.batch_attempts as attempts
        from workflow_trigger t
        where t.batch_due_at <= now()
        order by t.batch_due_at
        limit 25
        for update of t skip locked
        """
    ).fetchall()
    return _launch_batches_and_crons(conn, launched, batches)


def _pass_over_events(conn) -> None:
    """Workflows are switched off: read past what happened, and forget what was waiting to be tried again or to run as
    a batch, so that none of it fires once they are switched on again."""
    for _ in range(20):
        if (
            len(draining.drain(conn, DISPATCHER, kinds=_BUS_VISIBLE_KINDS, include_external=True, limit=500))
            < 500
        ):
            break
    conn.execute("delete from domain_event_failure where consumer = %s", (DISPATCHER,))
    conn.execute(f"update workflow_trigger set {CLEAR_BATCH} where batch_due_at is not null")


def _pass_over_due_crons(conn) -> None:
    due = conn.execute(
        """select trigger_id, cron_expr, timezone from workflow_trigger
           where kind = 'cron' and enabled and cron_expr is not null and next_run_at <= now()
           order by next_run_at limit 100 for update skip locked"""
    ).fetchall()
    for t in due:
        conn.execute(
            "update workflow_trigger set next_run_at = %s, updated_at = now() where trigger_id = %s",
            (
                next_cron_time(
                    t["cron_expr"],
                    t["timezone"] or "America/New_York",
                    after=datetime.now(UTC),
                    raise_if_none=False,
                ),
                t["trigger_id"],
            ),
        )


@periodic("event-bus-dispatch", seconds=2)
def _periodic_dispatch_event_bus(conn) -> int:
    from session_svc.features.evaluation import is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "workflows"):
        _pass_over_due_crons(conn)
        _pass_over_events(conn)
        return 0
    return dispatch_event_bus(conn)
