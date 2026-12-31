from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import HTTPException
from pydantic import BeforeValidator, Field, StringConstraints

from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.monitors.checks.lifecycle import start_check, stop_check
from session_svc.monitors.checks.watcher_run import checking, checks_today
from session_svc.monitors.definition import (
    ConditionIn,
    FigureIn,
    MonitorIn,
    clean_definition,
    clean_people,
    parse_definition,
    update_definition,
)
from session_svc.monitors.schedule import next_check
from session_svc.monitors.store import may_edit, owner_gone, visible_monitor
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_monitor_attention
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.making.audience import _in_room
from session_svc.platform_tools.making.inputs import Input, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal


class MonitorUpdateIn(Input):
    monitor_id: ShortStr
    name: (
        Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=1, max_length=120)] | None
    ) = None
    title: (
        Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=1, max_length=120)] | None
    ) = None
    subjects: list[str] | None = Field(default=None, max_length=20)
    figures: list[FigureIn] | None = Field(default=None, max_length=8)
    conditions: list[ConditionIn] | None = Field(default=None, max_length=20)
    rules: list[dict[str, Any]] | None = Field(default=None, max_length=20)
    schedule: dict[str, Any] | None = None
    on_changes: list[Literal["files", "documents", "data"]] | None = None
    tell: Literal["people", "everyone"] | None = None
    tell_people: list[str] | None = Field(default=None, max_length=50)
    post_in_room: bool | None = None
    daily_limit: int | None = Field(default=None, ge=1, le=48)
    restart: bool = False


def _merge_monitor_in(m: dict[str, Any], args: MonitorUpdateIn) -> MonitorIn:
    """Merge partial monitor update inputs with existing ``monitor`` DB columns into a validated ``MonitorIn``."""
    sub_names = {s["id"]: s["name"] for s in (m.get("subjects") or [])}
    fig_names = {f["id"]: f["name"] for f in (m.get("figures") or [])}
    existing_conditions: list[dict[str, Any]] = []
    for cond in m.get("conditions") or []:
        c = {k: v for k, v in cond.items() if k != "id"}
        if c.get("subject") in sub_names:
            c["subject"] = sub_names[c["subject"]]
        if c.get("figure") in fig_names:
            c["figure"] = fig_names[c["figure"]]
        existing_conditions.append(c)

    if args.conditions is not None:
        raw_conditions = [c.model_dump() for c in args.conditions]
    elif args.rules is not None:
        raw_conditions = list(args.rules)
    else:
        raw_conditions = existing_conditions

    raw_figures = (
        [f.model_dump() for f in args.figures]
        if args.figures is not None
        else [{"name": f["name"], "note": f.get("note", "")} for f in (m.get("figures") or [])]
    )
    raw_name = args.name if args.name is not None else (args.title if args.title is not None else m["name"])
    return parse_definition(
        {
            "name": raw_name,
            "subjects": args.subjects
            if args.subjects is not None
            else [s["name"] for s in (m.get("subjects") or [])],
            "figures": raw_figures,
            "conditions": raw_conditions,
            "schedule": args.schedule if args.schedule is not None else m["schedule"],
            "on_changes": args.on_changes if args.on_changes is not None else list(m.get("on_changes") or []),
            "tell": args.tell if args.tell is not None else m.get("tell", "people"),
            "tell_people": args.tell_people
            if args.tell_people is not None
            else list(m.get("tell_people") or []),
            "post_in_room": args.post_in_room
            if args.post_in_room is not None
            else bool(m.get("post_in_room", False)),
            "daily_limit": args.daily_limit
            if args.daily_limit is not None
            else min(48, int(m.get("daily_limit") or 12)),
        }
    )


def _mon_find(conn, ask: Ask) -> dict:
    m, _scope, space = visible_monitor(conn, ask.args.monitor_id, ask.who.principal_id)
    return {"monitor_id": m["monitor_id"], "space_id": space["space_id"]}


def _mon_update_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    if not may_edit(m, space, ask.who.principal_id):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can change it")
    _in_room(conn, ask, plan, ask.labels)
    defn = clean_definition(_merge_monitor_in(m, ask.args), old=m)
    combined_lids = sorted({*(m["label_ids"] or []), *ask.labels})
    classify_and_check_room_content(
        conn,
        space=space,
        actor=ask.who.principal_id,
        texts=extract_text_values(defn),
        existing_label_ids=combined_lids,
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
    )
    return Proposal(
        [("Monitor", defn["name"]), ("Room", space["name"]), ("Action", "Update monitor definition")],
        f"Update monitor '{m['name']}' in '{space['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=combined_lids,
    )


def _mon_update_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    before, _scope, space = visible_monitor(conn, plan["monitor_id"], person)
    if not may_edit(before, space, person):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can change it")
    stop_check(conn, plan["monitor_id"])
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    _in_room(conn, ask, plan, ask.labels)
    mon_in = _merge_monitor_in(m, ask.args)
    defn = clean_definition(mon_in, old=m)
    combined_lids = sorted({*(m["label_ids"] or []), *ask.labels})
    next_labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=extract_text_values(defn),
        existing_label_ids=combined_lids,
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
    )
    people = clean_people(
        conn,
        m["space_id"],
        mon_in.tell_people,
        m["created_by"],
    )
    new_cells = {(s["id"], f["id"]) for s in defn["subjects"] for f in defn["figures"]} - {
        (s["id"], f["id"]) for s in m["subjects"] for f in m["figures"]
    }
    was_attention = m["state"] == "attention"
    m = update_definition(conn, m, defn, people)
    if was_attention:
        settle_monitor_attention(
            conn, m["monitor_id"], f"Updated by {principal_name(conn, person)}", notify_users=(person,)
        )
    if set(next_labels) - set(m["label_ids"] or []):
        m = conn.execute(
            """update monitor set label_ids = (
                   select coalesce(array_agg(distinct x order by x), '{}'::int[])
                   from unnest(monitor.label_ids || %s::int[]) as x
               ) where monitor_id = %s returning *""",
            (next_labels, m["monitor_id"]),
        ).fetchone()
    if ask.args.restart:
        conn.execute(
            "update monitor set baseline_at = now(), tripped = '{}' where monitor_id = %s", (m["monitor_id"],)
        )
    conn.execute(
        "update monitor_check set status = 'cancelled', ended_at = now() where monitor_id = %s and status = 'running'",
        (m["monitor_id"],),
    )
    if (new_cells or ask.args.restart) and m["state"] in ("watching", "attention"):
        start_check(conn, m, "first")
    return (
        "monitor",
        m["monitor_id"],
        {"monitor_id": m["monitor_id"], "name": m["name"], "title": m["name"], "state": m["state"]},
    )


class MonitorIdIn(Input):
    monitor_id: ShortStr


def _mon_resume_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    orphaned = owner_gone(conn, m)
    if not may_edit(m, space, ask.who.principal_id) and not orphaned:
        raise HTTPException(403, "only the person who set this up, or the space's owner, can resume it")
    if m["state"] != "paused":
        raise HTTPException(409, "monitor is not paused")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this conversation is archived")
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", "Resume watching")],
        f"Resume paused monitor '{m['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_resume_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    orphaned = owner_gone(conn, m)
    if not may_edit(m, space, person) and not orphaned:
        raise HTTPException(403, "only the person who set this up, or the space's owner, can resume it")
    if m["state"] != "paused":
        raise HTTPException(409, "monitor is not paused")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this conversation is archived")
    run_as = person if orphaned else m["run_as"]
    m = conn.execute(
        """update monitor set state = 'watching', state_reason = '', run_as = %s, next_check_at = %s, fail_count = 0,
                  told_attention = false, tell_people = %s, updated_at = now() where monitor_id = %s returning *""",
        (run_as, next_check(m["schedule"]), m["tell_people"] or [person], m["monitor_id"]),
    ).fetchone()
    settle_monitor_attention(
        conn, m["monitor_id"], f"Resumed by {principal_name(conn, person)}", notify_users=(person,)
    )
    seen = conn.execute(
        """select count(distinct (subject_id, figure_id))::int as n from monitor_reading
           where monitor_id = %s and status = 'value' and created_at > now() - interval '1 hour'""",
        (m["monitor_id"],),
    ).fetchone()["n"]
    if seen < len(m["subjects"]) * len(m["figures"]) and not checking(conn, m["monitor_id"]):
        start_check(conn, m, "first")
    return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "state": m["state"]}


def _mon_check_now_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    if not may_edit(m, space, ask.who.principal_id):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can run a check")
    if m["state"] not in ("watching", "attention"):
        raise HTTPException(409, "start or resume the monitor first")
    if not m["figures"]:
        raise HTTPException(409, "it waits for new documents, so there is nothing to check now")
    if checks_today(conn, m["monitor_id"]) >= m["daily_limit"]:
        raise HTTPException(429, f"it has used its {m['daily_limit']} checks for today")
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", "Run check immediately")],
        f"Trigger an immediate check for monitor '{m['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_check_now_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    if not may_edit(m, space, person):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can run a check")
    if m["state"] not in ("watching", "attention"):
        raise HTTPException(409, "start or resume the monitor first")
    if not m["figures"]:
        raise HTTPException(409, "it waits for new documents, so there is nothing to check now")
    if checking(conn, m["monitor_id"]):
        return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "already_checking": True}
    if checks_today(conn, m["monitor_id"]) >= m["daily_limit"]:
        raise HTTPException(429, f"it has used its {m['daily_limit']} checks for today")
    start_check(conn, m, "manual")
    return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "started": True}


class MonitorFollowIn(Input):
    monitor_id: ShortStr
    follow: bool = True


def _mon_follow_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    verb = "Subscribe to" if ask.args.follow else "Unsubscribe from"
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", f"{verb} alerts")],
        f"{verb} alerts for monitor '{m['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_follow_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    m, _scope, _space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    people = [p for p in m["tell_people"] if p != person]
    updated = [*people, person] if ask.args.follow else people
    conn.execute("update monitor set tell_people = %s where monitor_id = %s", (updated, m["monitor_id"]))
    return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "following": ask.args.follow}


def _mon_delete_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    if not may_edit(m, space, ask.who.principal_id):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can delete it")
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", "Permanently delete monitor")],
        f"Permanently delete monitor '{m['name']}' and cancel any active check.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_delete_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    before, _scope, space = visible_monitor(conn, plan["monitor_id"], person)
    if not may_edit(before, space, person):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can delete it")
    stop_check(conn, plan["monitor_id"])
    conn.execute("delete from monitor where monitor_id = %s", (plan["monitor_id"],))
    settle_monitor_attention(conn, plan["monitor_id"], "No longer needed", notify_users=(person,))
    return "monitor", plan["monitor_id"], {"monitor_id": plan["monitor_id"], "deleted": True}
