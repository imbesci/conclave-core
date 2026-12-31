from __future__ import annotations

import json
from datetime import UTC, datetime

from session_svc.monitors.checks.alerts import _earlier, raise_alerts
from session_svc.monitors.checks.lifecycle import _title, _where, link_to
from session_svc.monitors.checks.taking_readings import _document_alerts, take_readings
from session_svc.monitors.checks.watcher_run import BACKOFF, FAILS_BEFORE_ATTENTION, LIVE
from session_svc.monitors.readings.confirming import confirm
from session_svc.monitors.readings.subjects import Found
from session_svc.monitors.rules import units
from session_svc.monitors.store import last_values, reading_floor
from session_svc.notifications.notify import notify
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.outcomes import Outcome, on_result


@on_result("monitor.check")
def _on_check(conn, o: Outcome) -> None:
    known = conn.execute(
        "select monitor_id from monitor_check where check_id = %s", (o.purpose_ref,)
    ).fetchone()
    if not known:
        return
    m = conn.execute(
        "select * from monitor where monitor_id = %s for update", (known["monitor_id"],)
    ).fetchone()
    check = conn.execute(
        "select * from monitor_check where check_id = %s for update", (o.purpose_ref,)
    ).fetchone()
    if not m or not check or check["status"] != "running":
        return
    if m["state"] not in LIVE:
        _end_check(conn, check, "cancelled", o)
        return
    if o.status != "done":
        _failed(conn, m, check, o)
        return
    labels = sorted(set(o.label_ids) | set(m["label_ids"]))
    space = conn.execute("select * from space where space_id = %s", (m["space_id"],)).fetchone()
    floor = reading_floor(conn, m, space["kind"])
    before = last_values(
        conn, m["monitor_id"], floor, epoch_info(conn, m["space_id"], o.epoch)["permitted_label_ids"]
    )
    reported = {(r["subject"], r["figure"]): r for r in o.result.get("readings", [])}
    found: dict[tuple[str, str], Found] = {}
    prior_labels: dict[tuple[str, str], list[int]] = {}
    for s in m["subjects"]:
        for f in m["figures"]:
            key = (s["id"], f["id"])
            entry = reported.get(key)
            if entry is None:
                found[key] = Found("unavailable", problem="The check didn't report this figure.")
                continue
            how = (before[key]["how"] or {}) if key in before else {}
            said_unit, earlier = entry.get("unit") or "", ""
            if (
                how.get("field")
                and how["field"] == entry.get("field")
                and how.get("server") == entry.get("server")
            ):
                inherited_unit = how.get("unit", "")
                earlier = _earlier(m, key, before[key])
                keep = inherited_unit or earlier or not units.is_fraction(said_unit)
                if inherited_unit != said_unit and keep:
                    entry = {**entry, "unit": inherited_unit}
                    if before[key]["label_ids"]:
                        prior_labels[key] = list(before[key]["label_ids"])
            found[key] = confirm(conn, o.task_id, s["name"], entry, said_unit=said_unit, earlier=earlier)
            if found[key].how.get("fraction") is False and before[key]["label_ids"]:
                prior_labels[key] = list(before[key]["label_ids"])
    alerts, problems = take_readings(
        conn, m, found, check_id=check["check_id"], epoch=o.epoch, labels=labels, prior_labels=prior_labels
    )
    doc_alerts, missed = _document_alerts(conn, m, check, o, labels)
    retry_docs = [{**d, "tries": d.get("tries", 0) + 1} for d in missed if d.get("tries", 0) < 2]
    if retry_docs:
        conn.execute(
            "update monitor set pending = pending || %s::jsonb, event_due_at = coalesce(event_due_at, %s) where monitor_id = %s",
            (json.dumps(retry_docs), datetime.now(UTC) + BACKOFF[0], m["monitor_id"]),
        )
    _end_check(
        conn, check, "attention" if problems else "ok", o, problem=" ".join(problems)[:1500], labels=labels
    )
    raise_alerts(conn, m, space, alerts + doc_alerts, epoch=o.epoch)
    if not problems:
        conn.execute(
            """update monitor set fail_count = 0, told_attention = false, state = 'watching', state_reason = ''
               where monitor_id = %s""",
            (m["monitor_id"],),
        )
        if m["state"] == "attention":
            from session_svc.notifications.event_notices.settling import settle_monitor_attention

            settle_monitor_attention(conn, m["monitor_id"], "Working again")
        return
    never_seen = [k for k, f in found.items() if f.status == "unavailable" and k not in before]
    unconfirmed = any(f.status == "unverified" for f in found.values())
    _count_failure(
        conn,
        m,
        _names(m, never_seen) if never_seen else "Some figures couldn't be confirmed.",
        at_once=bool(never_seen),
        retry=unconfirmed,
        labels=labels,
        epoch=o.epoch,
    )


def _names(m: dict, keys: list[tuple[str, str]]) -> str:
    names = {x["id"]: x["name"] for x in (*m["subjects"], *m["figures"])}
    shown = ", ".join(f"{names[f]} for {names[s]}" for s, f in keys[:3])
    more = f" and {len(keys) - 3} more" if len(keys) > 3 else ""
    return f"Couldn't find {shown}{more} in what this space can read. Reword the figure, or add a source that states it."


def _end_check(
    conn, check: dict, status: str, o: Outcome, *, problem: str = "", labels: list[int] | None = None
) -> None:
    added = check["label_ids"] if labels is None else labels
    conn.execute(
        """update monitor_check set status = %s, problem = %s, epoch = coalesce(%s, epoch), task_id = %s, usage = %s,
                  label_ids = (select coalesce(array_agg(distinct l order by l), '{}')
                               from unnest(label_ids || %s::int[]) l),
                  ended_at = now() where check_id = %s""",
        (
            status,
            problem,
            o.epoch,
            o.task_id,
            json.dumps(o.usage or {}, default=str),
            added,
            check["check_id"],
        ),
    )


def _plain_error(error: str) -> str:
    """A run's own error in words that help; the raw text stays in the task's record."""
    low = (error or "").casefold()
    if "spending cap" in low:
        return "This month's spending cap has been reached."
    if "token" in low or "budget" in low or "turn" in low:
        return "The check ran out of its allowance before finishing. Watch fewer names or figures in one monitor."
    if "not in this space" in low or "inactive" in low:
        return "The person this runs for no longer has access."
    if "disabled" in low or "scope" in low or "frozen" in low:
        return "A source this check needs is switched off."
    if "format" in low:
        return "The check came back in a form that couldn't be read."
    return "The check couldn't finish."


def _failed(conn, m: dict, check: dict, o: Outcome) -> None:
    documents = check["documents"]
    if documents:
        conn.execute(
            "update monitor set pending = %s::jsonb || pending where monitor_id = %s",
            (json.dumps(documents), m["monitor_id"]),
        )
    cancelled_before = conn.execute(
        """select status from monitor_check where monitor_id = %s and check_id <> %s order by created_at desc limit 1""",
        (m["monitor_id"], check["check_id"]),
    ).fetchone()
    if o.status == "cancelled" and not (cancelled_before and cancelled_before["status"] == "cancelled"):
        _end_check(conn, check, "cancelled", o)
        conn.execute(
            "update monitor set retry_at = now() + interval '2 minutes' where monitor_id = %s",
            (m["monitor_id"],),
        )
        return
    problem = _plain_error(o.error or "")
    _end_check(conn, check, "failed", o, problem=problem)
    _count_failure(conn, m, problem, at_once=False, retry=True, labels=m["label_ids"], epoch=m["epoch"])


def _count_failure(
    conn, m: dict, reason: str, *, at_once: bool, retry: bool, labels: list[int], epoch: int
) -> None:
    fails = m["fail_count"] + 1
    wait = BACKOFF[min(fails, len(BACKOFF)) - 1]
    attention = at_once or fails >= FAILS_BEFORE_ATTENTION or m["state"] == "attention"
    conn.execute(
        """update monitor set fail_count = %s, retry_at = %s, state = %s, state_reason = %s, told_attention = %s
           where monitor_id = %s""",
        (
            fails,
            datetime.now(UTC) + wait if retry else None,
            "attention" if attention else m["state"],
            reason if attention else "",
            m["told_attention"] or attention,
            m["monitor_id"],
        ),
    )
    if attention and not m["told_attention"]:
        space = conn.execute("select name, kind from space where space_id = %s", (m["space_id"],)).fetchone()
        where = _where(space)
        notify(
            conn,
            [m["run_as"]],
            kind="monitor.attention",
            severity="action",
            title=_title(m, space, "Monitor needs attention"),
            safe_title=f"Monitor needs attention in {where}",
            body=f"{m['name']}: {reason}",
            link=link_to(m["monitor_id"]),
            space_id=m["space_id"],
            epoch=m["epoch"],
            label_ids=m["label_ids"],
            source={"monitor_id": m["monitor_id"]},
            group_key=f"monitor:{m['monitor_id']}",
            group_title=f"{{n}} updates for a monitor in {where}",
        )
