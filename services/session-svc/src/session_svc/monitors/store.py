"""Who may see which monitor, and what of it. Every read of a monitor, reading, check or alert goes through here."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.monitors.rules import comparing, conditions, evaluating, units
from session_svc.monitors.rules import values as rules_values
from session_svc.monitors.schedule import checks_per_month, describe_schedule

CHART_POINTS = 400


@dataclass(frozen=True)
class Viewer:
    """One person looking at one space: which epochs and labels they may read there."""

    principal_id: str
    min_epoch: int
    permitted: frozenset[int]
    max_epoch: int = 2**31 - 1

    def may_read(self, row: dict) -> bool:
        return (
            row["epoch"] is not None
            and self.min_epoch <= row["epoch"] <= self.max_epoch
            and label_set_readable(row["label_ids"], self.permitted)
        )


def viewer_in(conn, space_id: str, viewer: str, *, missing: str = "unknown space") -> tuple[Viewer, dict]:
    """The viewer's scope in a space and the space itself. Someone outside gets the same 404 as for no such space."""
    try:
        space, min_epoch, permitted = room_scope(
            conn, space_id, viewer, not_member_detail=missing, expire_all_in_space=True
        )
    except HTTPException as exc:
        raise HTTPException(404, missing) if exc.status_code == 404 else exc from None
    return Viewer(viewer, min_epoch, frozenset(permitted)), space


def visible_monitor(conn, monitor_id: str, viewer: str, *, lock: bool = False) -> tuple[dict, Viewer, dict]:
    """The monitor, the viewer's scope and the space, or 404 when they may not know it exists."""
    missing = HTTPException(404, "unknown monitor")
    m = conn.execute("select * from monitor where monitor_id = %s", (monitor_id,)).fetchone()
    if not m:
        raise missing
    scope, space = viewer_in(conn, m["space_id"], viewer, missing="unknown monitor")
    if lock:
        m = conn.execute("select * from monitor where monitor_id = %s for update", (monitor_id,)).fetchone()
        if not m:
            raise missing
    if not scope.may_read(m):
        raise missing
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "monitors", viewer, space_id=m["space_id"]):
        raise HTTPException(403, "Monitors & watchlists are disabled by feature flag policy.")
    return m, scope, space


def may_edit(m: dict, space: dict, viewer: str) -> bool:
    return viewer in (m["created_by"], m["run_as"], space["created_by"])


def owner_gone(conn, m: dict) -> bool:
    return not conn.execute(
        """select 1 from space_member sm join principal p using (principal_id)
           where sm.space_id = %s and sm.principal_id = %s and coalesce(p.active, true)""",
        (m["space_id"], m["run_as"]),
    ).fetchone()


def newest_member_epoch(conn, space_id: str, kind: str) -> int:
    """In a private room, what everyone there now can see starts here."""
    if kind != "private":
        return 0
    row = conn.execute(
        "select coalesce(max(joined_epoch), 0) as e from space_member where space_id = %s", (space_id,)
    ).fetchone()
    return int(row["e"])


def reading_floor(conn, m: dict, kind: str) -> int:
    """The oldest epoch whose readings everyone who can see this monitor may see. Usually the monitor's own; later once
    it has been shown to people who joined after some of its readings were taken."""
    if kind != "private":
        return 0
    row = conn.execute(
        "select coalesce(max(joined_epoch), 0) as e from space_member where space_id = %s and joined_epoch <= %s",
        (m["space_id"], m["epoch"]),
    ).fetchone()
    return int(row["e"])


def last_values(
    conn,
    monitor_id: str,
    floor: int,
    permitted: frozenset[int] | set[int] | list[int],
    *,
    ceiling: int = 2**31 - 1,
) -> dict:
    """The newest confirmed reading of each subject and figure, by ``(subject_id, figure_id)``."""
    rows = conn.execute(
        """select distinct on (subject_id, figure_id) * from monitor_reading
           where monitor_id = %s and status = 'value' and epoch between %s and %s and label_ids <@ %s::int[]
           order by subject_id, figure_id, created_at desc""",
        (monitor_id, floor, ceiling, sorted(permitted)),
    ).fetchall()
    return {(r["subject_id"], r["figure_id"]): r for r in rows}


def first_values(
    conn,
    m: dict,
    floor: int,
    permitted: frozenset[int] | set[int] | list[int],
    *,
    ceiling: int = 2**31 - 1,
) -> dict:
    """The starting value of each subject and figure, which "since the start" compares with."""
    rows = conn.execute(
        """select distinct on (subject_id, figure_id) * from monitor_reading
           where monitor_id = %s and status = 'value' and epoch between %s and %s and label_ids <@ %s::int[] and created_at >= %s
           order by subject_id, figure_id, created_at""",
        (m["monitor_id"], floor, ceiling, sorted(permitted), m["baseline_at"]),
    ).fetchall()
    return {(r["subject_id"], r["figure_id"]): r for r in rows}


def applies(cond: dict, subject_id: str, figure_id: str) -> bool:
    return (
        cond["type"] != "new_document"
        and cond.get("subject") in (None, subject_id)
        and cond.get("figure") in (None, figure_id)
    )


def _breached(m: dict, subject_id: str, figure_id: str, now: dict | None, start: dict | None) -> list[str]:
    """Which conditions hold right now for this value, judged only from what the viewer can see."""
    value = evaluating.from_row(now) if now else None
    if value is None:
        return []
    out = []
    for c in m["conditions"]:
        if not applies(c, subject_id, figure_id):
            continue
        try:
            verdict = evaluating.evaluate(
                c, value, last=None, baseline=evaluating.from_row(start) if start else None
            )
        except units.ValueProblem:
            continue
        if verdict.holds:
            out.append(c["id"])
    return out


def _reading_out(r: dict, held: list[str]) -> dict[str, Any]:
    return {
        "subject": r["subject_id"], "figure": r["figure_id"], "status": r["status"], "shown": r["shown"],
        "kind": r["kind"], "value": float(r["value"]) if r["value"] is not None else None, "currency": r["currency"],
        "as_of": r["as_of"], "as_of_text": r["as_of_text"], "checked_at": r["created_at"], "evidence": r["evidence"],
        "problem": r["problem"], "breached": held,
    }  # fmt: skip


def _check_out(c: dict) -> dict[str, Any]:
    return {k: c[k] for k in ("check_id", "trigger", "status", "problem", "created_at", "ended_at")}


def _limits(m: dict, subject_id: str, figure_id: str, now: rules_values.Typed | None) -> list[dict[str, Any]]:
    """Limits to draw as lines on a chart, in the units its values use."""
    out = []
    for c in m["conditions"]:
        if c["type"] not in conditions.LEVELS or not applies(c, subject_id, figure_id):
            continue
        try:
            limit = rules_values.parse_value(c["limit"])
            limit = comparing.adopt(limit, now) if now else limit
            if now:
                comparing.comparable(now, limit)
        except units.ValueProblem:
            continue
        if limit.value is not None:
            out.append({"value": float(limit.value), "shown": c["limit"], "type": c["type"]})
    return out


def _summarize_monitors(
    conn, monitors: list[dict], scopes: dict[str, Viewer], spaces, names, counts
) -> list[dict[str, Any]]:
    newest = {sid: newest_member_epoch(conn, sid, s["kind"]) for sid, s in spaces.items()}
    out = []
    for m in monitors:
        scope, space = scopes[m["space_id"]], spaces[m["space_id"]]
        args = (m["monitor_id"], scope.min_epoch, scope.max_epoch, sorted(scope.permitted))
        latest = {
            (r["subject_id"], r["figure_id"]): r
            for r in conn.execute(
                """select distinct on (subject_id, figure_id) * from monitor_reading
                   where monitor_id = %s and epoch between %s and %s and label_ids <@ %s::int[]
                   order by subject_id, figure_id, created_at desc""",
                args,
            ).fetchall()
        }
        values = last_values(conn, m["monitor_id"], scope.min_epoch, scope.permitted, ceiling=scope.max_epoch)
        needs_start = any(c.get("since") == "baseline" for c in m["conditions"])
        starts = (
            first_values(conn, m, scope.min_epoch, scope.permitted, ceiling=scope.max_epoch)
            if needs_start
            else {}
        )
        cells = []
        for s in m["subjects"]:
            for f in m["figures"]:
                key = (s["id"], f["id"])
                seen = latest.get(key)
                if not seen:
                    continue
                good = values.get(key)
                held = _breached(m, *key, good, starts.get(key))
                cell = _reading_out(good or seen, held)
                if good and seen["reading_id"] != good["reading_id"]:
                    cell["newer_problem"] = seen["problem"]
                    cell["tried_at"] = seen["created_at"]
                cells.append(cell)
        checks = [
            c
            for c in conn.execute(
                "select * from monitor_check where monitor_id = %s order by created_at desc limit 10",
                (m["monitor_id"],),
            ).fetchall()
            if c["status"] == "running"
            or scope.may_read({**c, "epoch": 0 if c["epoch"] is None else c["epoch"]})
        ]
        last_alert = conn.execute(
            """select summary, created_at from monitor_alert
               where monitor_id = %s and epoch between %s and %s and label_ids <@ %s::int[] order by created_at desc limit 1""",
            args,
        ).fetchone()
        figure_names = {f["id"]: f["name"] for f in m["figures"]}
        subject_names = {s["id"]: s["name"] for s in m["subjects"]}
        out.append(
            {
                "monitor_id": m["monitor_id"], "space_id": m["space_id"], "space_name": space["name"],
                "space_kind": space["kind"], "name": m["name"], "state": m["state"], "state_reason": m["state_reason"],
                "subjects": m["subjects"], "figures": m["figures"],
                "conditions": [
                    {
                        **c,
                        "text": conditions.describe(c, figure_names.get(c.get("figure") or "", ""))
                        + (f" ({subject_names[c['subject']]})" if c.get("subject") in subject_names else ""),
                    }
                    for c in m["conditions"]
                ],
                "schedule": m["schedule"], "schedule_text": describe_schedule(m["schedule"]),
                "checks_per_month": checks_per_month(m["schedule"]), "on_changes": m["on_changes"],
                "daily_limit": m["daily_limit"], "at_daily_limit": counts.get(m["monitor_id"], 0) >= m["daily_limit"],
                "tell": m["tell"], "tell_people": [{"id": p, "name": names.get(p, p)} for p in m["tell_people"]],
                "post_in_room": m["post_in_room"],
                "created_by": m["created_by"], "created_by_name": names.get(m["created_by"], m["created_by"]),
                "run_as": m["run_as"], "run_as_name": names.get(m["run_as"], m["run_as"]),
                "created_at": m["created_at"], "source_task_id": m["source_task_id"],
                "source_message_id": m["source_message_id"],
                "next_check_at": _next(m), "checking": any(c["status"] == "running" for c in checks),
                "last_check": next((_check_out(c) for c in checks if c["status"] != "running"), None),
                "latest": cells, "breaches": sum(1 for c in cells if c["breached"]), "last_alert": last_alert,
                "can_edit": space["archived_at"] is None and may_edit(m, space, scope.principal_id),
                "seen_by_everyone": m["epoch"] >= newest[m["space_id"]],
            }
        )  # fmt: skip
    return out


def summaries(conn, monitors: list[dict], scopes: dict[str, Viewer]) -> list[dict[str, Any]]:
    """Monitors as lists show them: state, newest values, last and next check. ``scopes`` is by space id."""
    if not monitors:
        return []
    ids = [m["monitor_id"] for m in monitors]
    spaces = {
        r["space_id"]: r
        for r in conn.execute(
            "select space_id, name, kind, created_by, current_epoch, archived_at from space where space_id = any(%s)",
            ([m["space_id"] for m in monitors],),
        ).fetchall()
    }
    people = {pid for m in monitors for pid in (m["created_by"], m["run_as"], *m["tell_people"])}
    names = {
        r["principal_id"]: r["display_name"]
        for r in conn.execute(
            "select principal_id, display_name from principal where principal_id = any(%s)", (list(people),)
        ).fetchall()
    }
    counts = {
        r["monitor_id"]: r["n"]
        for r in conn.execute(
            """select monitor_id, count(*)::int as n from monitor_check
               where monitor_id = any(%s) and created_at > now() - interval '24 hours'
                 and status <> 'cancelled' and trigger <> 'created' group by monitor_id""",
            (ids,),
        ).fetchall()
    }
    return _summarize_monitors(conn, monitors, scopes, spaces, names, counts)


def _next(m: dict) -> datetime | None:
    if m["state"] not in ("watching", "attention"):
        return None
    if m["retry_at"]:
        return m["retry_at"]
    times = [t for t in (m["next_check_at"], m["event_due_at"]) if t]
    return max(min(times), datetime.now(UTC)) if times else None


def detail(conn, m: dict, scope: Viewer) -> dict[str, Any]:
    """One monitor's page: its summary, the history of each figure, past alerts, and recent checks."""
    (out,) = summaries(conn, [m], {m["space_id"]: scope})
    args = (m["monitor_id"], scope.min_epoch, scope.max_epoch, sorted(scope.permitted))
    history: dict[tuple[str, str], list[dict]] = {}
    for r in conn.execute(
        """select * from (
             select *, row_number() over (partition by subject_id, figure_id order by created_at desc) as n
             from monitor_reading
             where monitor_id = %s and epoch between %s and %s and label_ids <@ %s::int[] and status = 'value') x
           where n <= %s order by created_at""",
        (*args, CHART_POINTS),
    ).fetchall():
        history.setdefault((r["subject_id"], r["figure_id"]), []).append(r)
    out["history"] = [
        {
            "subject": s["id"],
            "figure": f["id"],
            "limits": _limits(m, s["id"], f["id"], evaluating.from_row(points[-1])),
            "points": [
                {
                    "at": p["created_at"],
                    "value": float(p["value"]) if p["value"] is not None else None,
                    "shown": p["shown"],
                    "kind": p["kind"],
                    "as_of": p["as_of"],
                }
                for p in points
            ],
        }
        for s in m["subjects"]
        for f in m["figures"]
        if (points := history.get((s["id"], f["id"])))
    ]
    out["alerts"] = conn.execute(
        """select alert_id, subject_id as subject, figure_id as figure, condition_id as condition, summary, evidence,
                  created_at
           from monitor_alert where monitor_id = %s and epoch between %s and %s and label_ids <@ %s::int[]
           order by created_at desc limit 50""",
        args,
    ).fetchall()
    out["checks"] = [
        _check_out(c)
        for c in conn.execute(
            """select * from monitor_check where monitor_id = %s and status <> 'cancelled'
               order by created_at desc limit 40""",
            (m["monitor_id"],),
        ).fetchall()
        if scope.may_read({**c, "epoch": 0 if c["epoch"] is None else c["epoch"]})
    ]
    return out
