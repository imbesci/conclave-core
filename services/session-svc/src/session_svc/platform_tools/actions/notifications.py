from __future__ import annotations

from datetime import UTC, datetime, time
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import HTTPException
from pydantic import Field

from session_svc.live.hub.live_hub import hub
from session_svc.notifications.notify import user_channel
from session_svc.notifications.preferences import next_brief, preferences
from session_svc.platform_tools.actions.common import OptShort, ShortStr
from session_svc.platform_tools.making.audience import _target
from session_svc.platform_tools.making.inputs import Input, Named
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.read_state import mark_room


class NotificationsManageIn(Input):
    action: Literal["mark_read", "mark_unread", "clear", "mute_room", "unmute_room", "set_preferences"]
    notification_ids: list[ShortStr] = Field(default_factory=list, max_length=200)
    all: bool = False
    room: Named = ""
    quiet_enabled: bool | None = None
    quiet_start: OptShort = ""
    quiet_end: OptShort = ""
    brief_enabled: bool | None = None
    brief_time: OptShort = ""
    time_zone: OptShort = ""


def _notif_find(conn, ask: Ask) -> dict:
    if ask.args.action in ("mute_room", "unmute_room"):
        room = _target(conn, ask, ask.args.room)
        return {"space_id": room["space_id"], "action": ask.args.action}
    return {"action": ask.args.action}


def _notif_card(conn, ask: Ask, plan: dict) -> Proposal:
    a = ask.args
    if a.action == "set_preferences":
        if a.time_zone:
            try:
                ZoneInfo(a.time_zone)
            except ZoneInfoNotFoundError as exc:
                raise HTTPException(400, f"unknown time zone: {a.time_zone}") from exc
        for val in (a.quiet_start, a.quiet_end, a.brief_time):
            if val:
                try:
                    time.fromisoformat(val)
                except ValueError as exc:
                    raise HTTPException(400, f"invalid HH:MM clock time: {val}") from exc
    return Proposal(
        [
            ("Action", a.action),
            (
                "Scope",
                plan.get("space_id")
                or ("All notifications" if a.all else f"{len(a.notification_ids)} item(s)"),
            ),
        ],
        f"Update your notification settings ({a.action}).",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _notif_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    a = ask.args
    if a.action in ("mark_read", "mark_unread", "clear"):
        mode = {"mark_read": "read", "mark_unread": "unread", "clear": "clear"}[a.action]
        where, val = (
            ("true", {})
            if a.all
            else (
                ("notification_id = any(%(ids)s)", {"ids": a.notification_ids})
                if a.notification_ids
                else ("false", {})
            )
        )
        change = {
            "read": "read_at = coalesce(read_at, now())",
            "unread": "read_at = null",
            "clear": "cleared_at = now(), read_at = coalesce(read_at, now())",
        }[mode]
        still = {"read": "read_at is null", "unread": "read_at is not null", "clear": "true"}[mode]
        rows = conn.execute(
            f"update notification set {change} where principal_id = %(pid)s and cleared_at is null and {still} and {where} returning notification_id",
            {"pid": person, **val},
        ).fetchall()
        if rows:
            hub.publish_space_event(user_channel(person), "read", conn=conn)
        return "notifications", person, {"action": a.action, "changed": len(rows)}

    if a.action in ("mute_room", "unmute_room"):
        res = mark_room(conn, person, plan["space_id"], muted=(a.action == "mute_room"))
        return "notifications", plan["space_id"], {"action": a.action, "space_id": plan["space_id"], **res}

    old = preferences(conn, person, for_update=True)
    pref = dict(old)
    if a.time_zone:
        pref["time_zone"] = a.time_zone
    if a.quiet_enabled is not None:
        pref["quiet_enabled"] = a.quiet_enabled
    if a.quiet_start:
        pref["quiet_start"] = time.fromisoformat(a.quiet_start)
    if a.quiet_end:
        pref["quiet_end"] = time.fromisoformat(a.quiet_end)
    if a.brief_enabled is not None:
        pref["brief_enabled"] = a.brief_enabled
    if a.brief_time:
        pref["brief_time"] = time.fromisoformat(a.brief_time)
    conn.execute(
        """update user_preference set time_zone = %s, quiet_enabled = %s, quiet_start = %s,
                  quiet_end = %s, brief_enabled = %s, brief_time = %s, next_brief_at = %s
           where principal_id = %s""",
        (
            pref["time_zone"],
            pref["quiet_enabled"],
            pref["quiet_start"],
            pref["quiet_end"],
            pref["brief_enabled"],
            pref["brief_time"],
            next_brief(pref, datetime.now(UTC)),
            person,
        ),
    )
    return (
        "notifications",
        person,
        {
            "action": "set_preferences",
            "quiet_enabled": pref["quiet_enabled"],
            "brief_enabled": pref["brief_enabled"],
        },
    )
