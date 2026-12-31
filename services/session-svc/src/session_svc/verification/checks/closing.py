from __future__ import annotations

from session_svc.tasks.launches.queueing import cancel_runs
from session_svc.verification.checks.agent_results import _claims_waiting, _fail, _give_up, _leave_unchecked
from session_svc.verification.checks.settings import _TOO_LONG


def _end_late_batch(conn, check_id: str, launch: dict) -> None:
    if launch["task_id"]:
        task = conn.execute(
            "select status from task where task_id = %s for update", (launch["task_id"],)
        ).fetchone()
        if task and task["status"] != "running":
            return
    conn.execute(
        "update agent_launch set status = 'cancelled', error = 'timed out' where launch_id = %s",
        (launch["launch_id"],),
    )
    if launch["task_id"]:
        conn.execute(
            "update task set status = 'cancelled', ended_at = now() where status = 'running' and root_task_id = %s",
            (launch["task_id"],),
        )
    check = conn.execute("select * from content_check where check_id = %s for update", (check_id,)).fetchone()
    if not check or not check["current"] or check["status"] != "checking":
        return
    spec = launch["spec"] if isinstance(launch["spec"], dict) else {}
    owned = [n for n in spec.get("claim_ns") or [] if isinstance(n, int)]
    if owned and int(spec.get("batch_count") or 1) > 1:
        _leave_unchecked(conn, check_id, owned)
        if not _claims_waiting(conn, check_id):
            _give_up(conn, check_id)
    else:
        cancel_runs(conn, purpose_ref=check_id)
        _fail(conn, check_id, _TOO_LONG)
