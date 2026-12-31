from __future__ import annotations

import logging

from session_svc.automation.events.draining import _horizon
from session_svc.automation.events.settings import RETENTION_DAYS
from session_svc.automation.jobs import periodic

log = logging.getLogger("conclave.events")


def prune(conn) -> int:
    """Remove events older than the retention period. One that a workflow run names (``bus_event_id``) stays: what
    came from outside, a finished workflow, and an event of the room that a trigger matched."""
    return conn.execute(
        "delete from domain_event where created_at < now() - make_interval(days => %s) and bus_event_id is null",
        (RETENTION_DAYS,),
    ).rowcount


LATE_AFTER_SECONDS = 60


@periodic("events-late", seconds=60)
def warn_when_late(conn) -> int:
    """Notifications, checks and monitors all wait behind the oldest open transaction here, so say when one holds them up."""
    late = conn.execute(
        """select count(*)::int as n, coalesce(extract(epoch from now() - min(created_at)), 0)::int as seconds
           from domain_event where txid >= %s::xid8 and created_at < now() - make_interval(secs => %s)""",
        (_horizon(conn), LATE_AFTER_SECONDS),
    ).fetchone()
    if late["n"]:
        pids = conn.execute(
            """select array_agg(pid order by xact_start) as pids from pg_stat_activity
               where datname = current_database() and pid <> pg_backend_pid()
                 and xact_start < now() - make_interval(secs => %s)""",
            (LATE_AFTER_SECONDS,),
        ).fetchone()["pids"]
        log.warning(
            "%d events have waited up to %d s behind an open transaction (Postgres sessions %s)",
            late["n"],
            late["seconds"],
            pids,
        )
    return late["n"]
