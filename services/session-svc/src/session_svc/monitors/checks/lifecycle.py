from __future__ import annotations

import json
from datetime import UTC, datetime

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id

from session_svc.monitors.checks.watcher_run import (
    BURST,
    CHECK_SCHEMA,
    DOCUMENTS_PER_CHECK,
    _hints,
    _prompt,
    checks_today,
)
from session_svc.monitors.schedule import next_check
from session_svc.notifications.notify import notify
from session_svc.spaces.epochs import epoch_info, members
from session_svc.tasks.launches.queueing import cancel_runs, enqueue_run


def start_check(conn, m: dict, trigger: str) -> str | None:
    """Queue one check. The caller holds the monitor's row lock. Returns ``None`` when there is nothing to run."""
    space = conn.execute("select * from space where space_id = %s", (m["space_id"],)).fetchone()
    info = epoch_info(conn, m["space_id"], space["current_epoch"])
    upcoming = next_check(m["schedule"])
    if not label_set_readable(m["label_ids"], set(info["permitted_label_ids"])) or not label_set_readable(
        m["label_ids"], viewer_permitted(conn, m["run_as"])
    ):
        pause(conn, m, "This space can no longer read what the monitor was set up from.")
        return None
    pending = list(m["pending"])
    if trigger != "manual" and checks_today(conn, m["monitor_id"]) >= m["daily_limit"]:
        conn.execute(
            """update monitor set next_check_at = %s, retry_at = null,
                      event_due_at = case when event_due_at is null then null else now() + interval '1 hour' end
               where monitor_id = %s""",
            (upcoming, m["monitor_id"]),
        )
        return None
    documents, rest = pending[:DOCUMENTS_PER_CHECK], pending[DOCUMENTS_PER_CHECK:]
    due_again = datetime.now(UTC) + BURST if rest else None
    conn.execute(
        """update monitor set next_check_at = %s, event_due_at = %s, retry_at = null, pending = %s
           where monitor_id = %s""",
        (upcoming, due_again, json.dumps(rest), m["monitor_id"]),
    )
    if not m["figures"] and not documents:
        return None
    check_id = new_id("mck")
    hints = _hints(conn, m, space, info["permitted_label_ids"])
    launch_id = enqueue_run(
        conn,
        space_id=m["space_id"],
        requested_by=m["run_as"],
        role="watcher",
        prompt=_prompt(m, hints, documents),
        purpose="monitor.check",
        purpose_ref=check_id,
        result_schema=CHECK_SCHEMA,
        group_key=f"monitors:{m['space_id']}",
        group_limit=2,
    )
    conn.execute(
        """insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, trigger, documents, launch_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            check_id,
            m["monitor_id"],
            m["space_id"],
            space["current_epoch"],
            m["label_ids"],
            trigger,
            json.dumps(documents),
            launch_id,
        ),
    )
    return check_id


def stop_check(conn, monitor_id: str) -> None:
    """Cancel a running check. Call this *before* locking the monitor: a finishing run locks its task first."""
    row = conn.execute(
        "select check_id from monitor_check where monitor_id = %s and status = 'running'", (monitor_id,)
    ).fetchone()
    if row:
        cancel_runs(conn, purpose_ref=row["check_id"])
        conn.execute(
            "update monitor_check set status = 'cancelled', ended_at = now() where check_id = %s and status = 'running'",
            (row["check_id"],),
        )


def _where(space: dict) -> str:
    """How to refer to a space in text that may leave the app; personal sessions are auto-titled from prompts."""
    return "your personal workspace" if space.get("kind") == "personal" else space["name"]


def _title(m: dict, space: dict, what: str) -> str:
    """Titles travel to email and phones, so a name taken from restricted material stays out of them."""
    return f"{what}: {m['name']}" if not m["label_ids"] else f"{what} in {_where(space)}"


def link_to(monitor_id: str) -> str:
    return f"/monitors/{monitor_id}"


def _space_owner(conn, m: dict) -> list[str]:
    """Whoever looks after the space: its creator, or the longest-standing member if they have gone."""
    row = conn.execute(
        """select sm.principal_id from space_member sm join principal p using (principal_id) join space s using (space_id)
           where sm.space_id = %s and coalesce(p.active, true) and not p.is_service and sm.principal_id <> %s
             and (s.kind <> 'private' or sm.joined_epoch <= %s)
           order by (sm.principal_id = s.created_by) desc, sm.joined_at, sm.principal_id limit 1""",
        (m["space_id"], m["run_as"], m["epoch"]),
    ).fetchone()
    return [row["principal_id"]] if row else []


def pause(conn, m: dict, reason: str, *, tell: bool = True) -> None:
    conn.execute(
        """update monitor set state = 'paused', state_reason = %s, event_due_at = null, retry_at = null, pending = '[]',
                  updated_at = now() where monitor_id = %s""",
        (reason, m["monitor_id"]),
    )
    if tell:
        space = conn.execute("select name, kind from space where space_id = %s", (m["space_id"],)).fetchone()
        where = _where(space)
        notify(
            conn,
            _space_owner(conn, m) or [m["run_as"]],
            kind="monitor.attention",
            severity="action",
            title=_title(m, space, "Monitor paused"),
            safe_title=f"Monitor paused in {where}",
            body=f"{m['name']}: {reason}",
            link=link_to(m["monitor_id"]),
            space_id=m["space_id"],
            epoch=m["epoch"],
            label_ids=m["label_ids"],
            source={"monitor_id": m["monitor_id"]},
            group_key=f"monitor:{m['monitor_id']}",
            group_title=f"{{n}} updates for a monitor in {where}",
        )


def _recipients(conn, m: dict, labels: list[int]) -> list[str]:
    """The people to tell who may read all of it. Someone who may not isn't told that there was something."""
    people = members(conn, m["space_id"]) if m["tell"] == "everyone" else m["tell_people"]
    if not labels:
        return list(people)
    return [p for p in people if label_set_readable(labels, viewer_permitted(conn, p))]
