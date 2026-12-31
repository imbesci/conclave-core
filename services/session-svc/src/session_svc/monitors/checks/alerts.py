from __future__ import annotations

import json

from conclave_labels import label_set_readable
from conclave_service import new_id

from session_svc.files.stored_files import can_save_to_room
from session_svc.live.hub.live_hub import hub
from session_svc.monitors.checks.lifecycle import _recipients, _title, _where, link_to
from session_svc.monitors.readings.subjects import Earlier, Found
from session_svc.monitors.rules import conditions, evaluating, units, values
from session_svc.monitors.store import applies
from session_svc.notifications.notify import notify
from session_svc.spaces.epochs import epoch_info


def raise_alerts(
    conn, m: dict, space: dict, alerts: list[dict], *, epoch: int, skip: str | None = None
) -> int:
    """Record alerts and tell people once for all of them together. An alert already recorded isn't told again."""
    fresh = []
    for a in alerts:
        alert_epoch = min(epoch, a.get("epoch", epoch))
        row = conn.execute(
            """insert into monitor_alert (alert_id, monitor_id, check_id, space_id, epoch, label_ids, subject_id, figure_id,
                                          condition_id, summary, before_shown, after_shown, evidence, dedupe_key)
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               on conflict (monitor_id, dedupe_key) do nothing returning alert_id""",
            (
                new_id("mal"), m["monitor_id"], a.get("check_id"), m["space_id"], alert_epoch, a["label_ids"], a["subject"],
                a.get("figure", ""), a["condition"], a["summary"][:600], a.get("before", ""), a.get("after", ""),
                json.dumps(a["evidence"]) if a.get("evidence") else None, a["key"],
            ),
        ).fetchone()  # fmt: skip
        if row:
            fresh.append({**a, "alert_id": row["alert_id"], "epoch": alert_epoch})
    if not fresh:
        return 0
    labels = sorted({lid for a in fresh for lid in a["label_ids"]} | set(m["label_ids"]))
    alert_min_epoch = min(epoch, m["epoch"], *(a["epoch"] for a in fresh))
    lines = list(dict.fromkeys(a["summary"] for a in fresh))
    body = "\n".join(lines[:12]) + (f"\nand {len(lines) - 12} more" if len(lines) > 12 else "")
    first = fresh[0]["alert_id"]
    where = _where(space)
    notify(
        conn,
        [p for p in _recipients(conn, m, labels) if p != skip],
        kind="monitor.alert",
        severity="alert",
        title=_title(m, space, "Monitor alert"),
        safe_title=f"Monitor alert in {where}",
        body=body,
        link=link_to(m["monitor_id"]),
        space_id=m["space_id"],
        epoch=alert_min_epoch,
        label_ids=labels,
        source={"monitor_id": m["monitor_id"], "alert_id": first},
        dedupe_key=f"monitor:{first}",
        group_key=f"monitor-alert:{m['monitor_id']}",
        group_title=f"{{n}} alerts from a monitor in {where}",
    )
    if m["post_in_room"]:
        _post_in_room(conn, m, space, body, labels, alert_min_epoch)
    return len(fresh)


def _post_in_room(conn, m: dict, space: dict, body: str, labels: list[int], epoch: int) -> None:
    """A line in the conversation, only when everyone in the room now may see both the monitor and the figures."""
    current = epoch_info(conn, m["space_id"], space["current_epoch"])
    if not can_save_to_room(conn, space, epoch, int(m["epoch"])):
        return
    if not label_set_readable(labels, set(current["permitted_label_ids"])):
        return
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
           values (%s, %s, %s, 'system', 'event', %s, %s)""",
        (
            new_id("msg"),
            m["space_id"],
            space["current_epoch"],
            json.dumps({"text": f"{m['name']}: {body}", "monitor_id": m["monitor_id"]}),
            labels,
        ),
    )
    hub.publish_space_event(m["space_id"], "message", epoch=space["current_epoch"], conn=conn)


def save_reading(
    conn, m: dict, check_id: str, epoch: int, labels: list[int], subject_id: str, figure_id: str, found: Found
) -> dict:
    value = evaluating.to_row(found.typed) if found.typed else {}
    row = conn.execute(
        """insert into monitor_reading (reading_id, monitor_id, check_id, space_id, epoch, label_ids, subject_id,
                 figure_id, status, kind, value, step, currency, shown, as_of, as_of_text, evidence, how, problem)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           on conflict (check_id, subject_id, figure_id) do nothing returning *""",
        (
            new_id("mrd"), m["monitor_id"], check_id, m["space_id"], epoch, labels, subject_id, figure_id, found.status,
            value.get("kind"), value.get("value"), value.get("step"), value.get("currency"), value.get("shown", ""),
            found.as_of, found.as_of_text[:80], json.dumps(found.evidence) if found.evidence else None,
            json.dumps(found.how, default=str), found.problem[:500],
        ),
    ).fetchone()  # fmt: skip
    return row


def suspicious(found: Found, last: dict | None, *, show_prior: bool = True) -> str:
    """Why a confirmed figure still shouldn't be compared with the last one, or an empty string."""
    if not last or not found.typed:
        return ""
    if found.as_of and last["as_of"] and found.as_of < last["as_of"]:
        if show_prior:
            return f"This check found an older figure than the last one ({found.as_of_text}, not {last['as_of_text']})."
        return f"This check found an older figure than the last one ({found.as_of_text})."
    before = evaluating.from_row(last)
    now = found.typed
    if before and before.value and now.value and now.kind in ("amount", "number"):
        ratio = abs(now.value / before.value)
        if any(abs(ratio / n - 1) < values.Decimal("0.2") for n in (1000, 1_000_000, 1_000_000_000)) or any(
            abs(ratio * n - 1) < values.Decimal("0.2") for n in (1000, 1_000_000, 1_000_000_000)
        ):
            if show_prior:
                return f"{now.shown} is about a thousand times off the last value ({before.shown}), so the units may differ."
            return f"{now.shown} looks far off the last value, so the units may differ."
    return ""


def _limit_kinds(m: dict, key: tuple[str, str]) -> set[str | None]:
    return {conditions.limit_kind(c) for c in m["conditions"] if applies(c, *key)} - {None}


def _earlier(m: dict, key: tuple[str, str], before: dict) -> Earlier:
    """How to go on with a figure whose last reading may be a fraction that was kept as it is written."""
    kinds, unit = _limit_kinds(m, key), before["how"].get("unit") or ""
    if before["how"].get("fraction"):
        return ""
    if before["kind"] == "number":
        return "" if "percent" in kinds and "number" not in kinds else "keep"
    if before["kind"] == "percent" and units.is_percent(unit) and "percent" not in kinds:
        return "ask" if "number" in kinds else "keep"
    return ""
