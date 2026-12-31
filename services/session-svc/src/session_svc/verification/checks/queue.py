from __future__ import annotations

import logging

from session_svc.automation.jobs import periodic
from session_svc.tasks.launches.queueing import cancel_runs
from session_svc.tasks.supervised import supervise
from session_svc.verification.checks.agent_results import _fail, _give_up
from session_svc.verification.checks.closing import _end_late_batch
from session_svc.verification.checks.first_pass import _first_pass
from session_svc.verification.checks.settings import AGENT_MINUTES, MAX_CHECK_MINUTES, PURPOSE, QUEUED_MINUTES

log = logging.getLogger("conclave.verification")


@periodic("verify-run", seconds=1)
def _run_queued(conn) -> int:
    from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "verification"):
        return 0
    rows = conn.execute(
        """select * from content_check where status = 'queued' and current and subject_kind <> 'workbook'
           order by required desc, created_at limit 50 for update skip locked"""
    ).fetchall()
    ran = 0
    for row in rows:
        if row.get("requested_by") and not is_feature_enabled(
            conn, "verification", row["requested_by"], space_id=row["space_id"]
        ):
            conn.execute(
                """update content_check
                   set status = 'failed', current = false,
                       error = 'Verification disabled by feature flag policy',
                       finished_at = now()
                   where check_id = %s and status = 'queued'""",
                (row["check_id"],),
            )
            continue
        if ran >= 3:
            break
        try:
            with conn.transaction():
                _first_pass(conn, row)
            ran += 1
        except Exception:
            log.exception("check %s failed", row["check_id"])
            _fail(conn, row["check_id"], "Something went wrong while checking. Try again.")
    return ran


def _open_checks(conn) -> list[dict]:
    return conn.execute(
        "select check_id as id, '' as rev from content_check where status = 'checking' and current order by created_at"
    ).fetchall()


def tend_check(conn, check_id: str) -> float | None:
    """End the batches of this check that ran out of time, or the check itself. The rest is decided without them."""
    late = conn.execute(
        """select l.launch_id, l.task_id, l.spec from agent_launch l
           where l.purpose = %s and l.purpose_ref = %s and l.status in ('queued', 'claimed', 'started')
             and (l.task_id is null or exists (select 1 from task t where t.task_id = l.task_id and t.status = 'running'))
             and (l.claimed_at < now() - make_interval(mins => %s)
                  or (l.claimed_at is null and l.created_at < now() - make_interval(mins => %s)))
           order by l.created_at for update of l skip locked""",
        (PURPOSE, check_id, AGENT_MINUTES, QUEUED_MINUTES),
    ).fetchall()
    for launch in late:
        _end_late_batch(conn, check_id, launch)

    check = conn.execute(
        """select *, created_at < now() - make_interval(mins => %s) as too_old,
                  extract(epoch from created_at + make_interval(mins => %s) - now())::float as left_to_queue
           from content_check where check_id = %s for update""",
        (MAX_CHECK_MINUTES, QUEUED_MINUTES, check_id),
    ).fetchone()
    if not check or not check["current"] or check["status"] != "checking":
        return None
    batches = conn.execute(
        """select extract(epoch from claimed_at + make_interval(mins => %s) - now())::float as left_to_work
           from agent_launch where purpose = %s and purpose_ref = %s and status in ('queued', 'claimed', 'started')""",
        (AGENT_MINUTES, PURPOSE, check_id),
    ).fetchall()
    if check["too_old"] or (not batches and check["left_to_queue"] <= 0):
        cancel_runs(conn, purpose_ref=check_id)
        _give_up(conn, check_id)
        return None
    return min([60.0, *(b["left_to_work"] for b in batches if (b["left_to_work"] or 0) > 0)])


supervise("check", open=_open_checks, tend=tend_check)
