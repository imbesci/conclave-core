from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from conclave_db import after_commit

from session_svc.automation.jobs import periodic, wake_job
from session_svc.notifications.morning_brief.building import build_brief
from session_svc.notifications.morning_brief.sections import LATE_HOURS
from session_svc.notifications.notify import notify_one
from session_svc.notifications.preferences import PREF_COLUMNS, next_brief, zone

log = logging.getLogger("conclave.brief")

_DUE = """from user_preference up join principal p using (principal_id)
          where up.brief_enabled and up.next_brief_at <= now() and p.active and not p.is_service"""


@periodic("morning-brief", seconds=20)
def send_briefs(conn) -> int:
    """Start the next brief that is due: one person each time, and straight on to the next while any are waiting.

    One at a time because a job is one transaction. Writing a brief takes a while and its reader's row of
    ``user_preference`` stays locked until the job commits. With everyone who is due locked together, any of them saving
    a setting would wait for all the briefs before theirs.
    """
    from session_svc.features.evaluation import is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "digest"):
        return 0
    now = datetime.now(UTC)
    pref = conn.execute(
        f"select {PREF_COLUMNS} {_DUE} order by up.next_brief_at limit 1 for update of up skip locked"
    ).fetchone()
    if not pref:
        return 0
    sent = _start_brief(conn, pref, now)
    if conn.execute(f"select 1 {_DUE} limit 1").fetchone():
        after_commit(conn, lambda: wake_job("morning-brief"))
    return sent


def _start_brief(conn, pref: dict, now: datetime) -> int:
    """One person's brief for the local date it was due on. ``brief_last_for_date`` only ever moves forward, which makes
    each date's brief happen once: after a clock change, a moved time zone, or on a second replica."""
    from session_svc.features.evaluation import is_feature_enabled
    from session_svc.notifications.delivery.queueing import queue_brief

    pid = pref["principal_id"]
    for_date = pref["next_brief_at"].astimezone(zone(pref)).date()
    conn.execute(
        "update user_preference set next_brief_at = %s where principal_id = %s", (next_brief(pref, now), pid)
    )
    if not is_feature_enabled(conn, "digest", pid):
        return 0
    if pref["next_brief_at"] < now - timedelta(hours=LATE_HOURS):
        return 0
    if pref["brief_last_for_date"] is not None and pref["brief_last_for_date"] >= for_date:
        return 0
    conn.execute(
        """update user_preference set brief_last_for_date = %s, brief_prev_sent_at = brief_last_sent_at,
                  brief_last_sent_at = %s where principal_id = %s""",
        (for_date, now, pid),
    )
    try:
        with conn.transaction():
            brief = build_brief(conn, pid, now=now)
            if not brief["sections"] and pref["brief_when_empty"] == "none":
                return 0
            notification_id = notify_one(
                conn,
                pid,
                kind="brief",
                title=f"Your morning brief: {brief['headline']}",
                link="/notifications/brief",
                dedupe_key=f"brief:{for_date}",
                source={"for_date": for_date.isoformat()},
            )
            if notification_id:
                queue_brief(conn, notification_id, pid, pref["brief_channels"])
            return 1
    except Exception:
        log.exception("could not prepare the brief of %s for %s", pid, for_date)
    return 0
