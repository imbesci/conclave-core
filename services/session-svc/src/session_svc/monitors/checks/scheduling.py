from __future__ import annotations

from datetime import UTC, datetime

from session_svc.automation.jobs import periodic
from session_svc.monitors.checks.finishing import _on_check
from session_svc.monitors.checks.lifecycle import pause, start_check
from session_svc.monitors.checks.watcher_run import STUCK_AFTER, checking
from session_svc.monitors.store import owner_gone
from session_svc.tasks.launches.outcomes import Outcome
from session_svc.tasks.launches.queueing import cancel_runs
from session_svc.tasks.supervised import supervise


@periodic("monitor-tick", seconds=15)
def _tick(conn) -> int:
    from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "monitors"):
        return 0
    _pause_orphans(conn)
    started = 0
    for m in conn.execute(
        """select m.* from monitor m
           where m.state in ('watching', 'attention')
             and (
               coalesce(m.event_due_at <= now(), false)
               or case when m.retry_at is not null then m.retry_at <= now()
                       else coalesce(m.next_check_at <= now(), false) end
             )
             and not exists (select 1 from monitor_check c where c.monitor_id = m.monitor_id and c.status = 'running')
           order by least(coalesce(m.retry_at, m.next_check_at), m.event_due_at) limit 100 for update of m skip locked"""
    ).fetchall():
        if not is_feature_enabled(conn, "monitors", m["run_as"], space_id=m["space_id"]):
            conn.execute(
                """update monitor
                   set next_check_at = greatest(coalesce(next_check_at, now()), now()) + interval '5 minutes',
                       retry_at = null,
                       event_due_at = null
                   where monitor_id = %s""",
                (m["monitor_id"],),
            )
            continue
        if started >= 20:
            break
        if checking(conn, m["monitor_id"]):
            continue
        now = datetime.now(UTC)
        trigger = (
            "event"
            if m["event_due_at"] and m["event_due_at"] <= now
            else "retry"
            if m["retry_at"] and m["retry_at"] <= now
            else "schedule"
        )
        started += start_check(conn, m, trigger) is not None
    return started


def _pause_orphans(conn) -> None:
    for m in conn.execute(
        """select m.*, s.archived_at from monitor m join space s using (space_id)
           left join space_member sm on sm.space_id = m.space_id and sm.principal_id = m.run_as
           join principal p on p.principal_id = m.run_as
           where m.state in ('watching', 'attention')
             and (sm.principal_id is null or not coalesce(p.active, true) or s.archived_at is not null)
           limit 50 for update of m skip locked"""
    ).fetchall():
        if owner_gone(conn, m):
            pause(
                conn,
                m,
                "The person it runs for no longer has access here. Anyone who can see it can take it over.",
            )
        else:
            pause(conn, m, "The conversation is archived.", tell=False)


def _open_checks(conn) -> list[dict]:
    return conn.execute(
        "select check_id as id, '' as rev from monitor_check where status = 'running'"
    ).fetchall()


def tend_check(conn, check_id: str) -> float | None:
    """A check whose run ended without telling us, or never ends, counts as failed instead of blocking the next one."""
    c = conn.execute(
        """select c.*, t.epoch as run_epoch,
                  c.created_at < now() - %s
                  or (c.created_at < now() - interval '10 minutes'
                      and (l.launch_id is null or l.status in ('failed', 'cancelled')
                           or (t.status <> 'running' and t.ended_at < now() - interval '5 minutes'))) as stuck
           from monitor_check c left join agent_launch l using (launch_id) left join task t on t.task_id = l.task_id
           where c.check_id = %s and c.status = 'running'""",
        (STUCK_AFTER, check_id),
    ).fetchone()
    if not c:
        return None
    if not c["stuck"]:
        return 60
    cancel_runs(conn, purpose_ref=check_id)
    _on_check(
        conn,
        Outcome(
            purpose="monitor.check",
            purpose_ref=check_id,
            status="failed",
            space_id=c["space_id"],
            requested_by="",
            error="the run stopped responding",
            epoch=c["run_epoch"],
        ),
    )
    return None


supervise("monitor", open=_open_checks, tend=tend_check)
