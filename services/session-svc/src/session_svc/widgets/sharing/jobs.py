from __future__ import annotations

from datetime import UTC, datetime, timedelta

from session_svc.approvals.stage_approval import window_over
from session_svc.tasks.supervised import supervise
from session_svc.widgets.sharing.notices import _ask_approvers
from session_svc.widgets.sharing.shares import _expire


def _open_requests(conn) -> list[dict]:
    return conn.execute(
        "select share_id as id, status as rev from widget_share where status = 'pending' order by created_at"
    ).fetchall()


def tend_share(conn, share_id: str) -> float | None:
    """Remind, or end what ran out of time. Seconds until the next look, or None once it is decided."""
    row = conn.execute("select * from widget_share where share_id = %s for update", (share_id,)).fetchone()
    if not row or row["status"] != "pending":
        return None
    share, now = dict(row), datetime.now(UTC)
    if window_over(share, share["ttl_hours"]):
        _expire(conn, share)
        return None
    due = (share["reminded_at"] or share["created_at"]) + timedelta(hours=share["reminder_hours"])
    if due <= now:
        _ask_approvers(conn, share, reminder=True)
        conn.execute("update widget_share set reminded_at = now() where share_id = %s", (share_id,))
        due = now + timedelta(hours=share["reminder_hours"])
    end = share["created_at"] + timedelta(hours=share["ttl_hours"])
    return (min(due, end) - now).total_seconds() + 1


supervise("widget_share", open=_open_requests, tend=tend_share)
