"""Reading, preferences, delivery channels and the morning brief, for ``session_svc.notify``.

The people-facing routes; what makes a notification is in ``notify_events``, room read state in ``read_state``, sending in
``notify_delivery``, the brief in ``brief``, and Teams in ``chat_api``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time as clock
from datetime import UTC, datetime, time
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from session_svc.access.live_access_watch import WAKE, backstop, watch
from session_svc.access.permissions import can, can_any, require_permission
from session_svc.config.common import _require_active
from session_svc.features.features import GLOBAL_FEATURES_CHANNEL
from session_svc.live.hub import hub
from session_svc.notifications import event_notices as notify_events
from session_svc.notifications import webpush
from session_svc.notifications.delivery import approval_notification_visible, use_database
from session_svc.notifications.event_notices import load_approval, settle_approval
from session_svc.notifications.morning_brief import build_brief
from session_svc.notifications.notify import user_channel
from session_svc.notifications.preferences import (
    CATEGORIES,
    OUTSIDE,
    category_of,
    firm_channels,
    next_brief,
    preferences,
    reachable,
    wants,
)
from session_svc.spaces.read_state import CAP, VISIBLE_SQL, mark_room, summary
from session_svc.teams.bridge import approval_outcome
from session_svc.teams.chat_api import build_chat_router, connection_summary

_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _me(conn, principal_id: str) -> dict:
    from session_svc.access.viewer_access import require_active_principal
    from session_svc.governance.compliance import expire_wall_crossings

    person = require_active_principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    expire_wall_crossings(conn, principal_id=principal_id)
    return person


class MarkIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    ids: list[str] = Field(default_factory=list, max_length=200)
    all: bool = False
    action: Literal["read", "unread", "clear"] = "read"
    approval_id: str | None = Field(default=None, max_length=100)
    link: str | None = Field(default=None, max_length=500)


class RoomIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    message_id: str | None = Field(default=None, max_length=100)
    thread_root_id: str | None = Field(default=None, max_length=100)
    unread: bool = False
    muted: bool | None = None


class PreferencesIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    channels: dict[str, dict[str, bool]] | None = None
    time_zone: str | None = Field(default=None, max_length=60)
    only_if_unset: bool = False
    quiet_enabled: bool | None = None
    quiet_start: str | None = None
    quiet_end: str | None = None
    urgent_in_quiet: bool | None = None
    brief_enabled: bool | None = None
    brief_time: str | None = None
    brief_days: list[int] | None = Field(default=None, max_length=7)
    brief_channels: list[Literal["push", "email", "teams"]] | None = Field(default=None, max_length=3)
    brief_when_empty: Literal["short", "none"] | None = None

    @field_validator("quiet_start", "quiet_end", "brief_time")
    @classmethod
    def _clock(cls, v: str | None) -> str | None:
        if v is not None and not _TIME.fullmatch(v):
            raise ValueError("use HH:MM")
        return v

    @field_validator("brief_days")
    @classmethod
    def _days(cls, v: list[int] | None) -> list[int] | None:
        if v is not None and any(d < 1 or d > 7 for d in v):
            raise ValueError("days are 1 (Monday) to 7")
        return sorted(set(v)) if v is not None else None

    @field_validator("channels")
    @classmethod
    def _known(cls, v: dict[str, dict[str, bool]] | None) -> dict[str, dict[str, bool]] | None:
        known = {c for c, _, _ in CATEGORIES}
        if v is not None and any(
            c not in known or any(ch not in OUTSIDE for ch in chs) for c, chs in v.items()
        ):
            raise ValueError("unknown category or channel")
        return v


class PushIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    endpoint: str = Field(min_length=10, max_length=1000)
    p256dh: str = Field(default="", max_length=200)
    auth: str = Field(default="", max_length=100)
    device: str = Field(default="", max_length=80)


class ChannelIn(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    enabled: bool | None = None
    allow_body: bool | None = None
    allow_decisions: bool | None = None


class PolicyOutsideIn(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    allowed: bool


class UnsubscribeIn(BaseModel):
    token: str = Field(min_length=20, max_length=100)


def _shown(n: dict, permitted: frozenset[int]) -> dict[str, Any]:
    return {
        "notification_id": n["notification_id"],
        "kind": n["kind"],
        "category": category_of(n["kind"], n["severity"]),
        "severity": n["severity"],
        "title": n["title"],
        "body": n["body"] if set(n["label_ids"]) <= permitted else "",
        "link": n["link"],
        "count": n["group_count"],
        "settled": n["settled"],
        "space_id": n["space_id"],
        "space_name": n.get("space_name"),
        "created_at": n["created_at"],
        "updated_at": n["updated_at"],
        "read": n["read_at"] is not None,
    }


def build_notifications_router(db: Database) -> APIRouter:
    use_database(db)
    router = APIRouter()
    router.include_router(build_chat_router(db))

    @router.get("/v1/notifications")
    def list_notifications(
        principal_id: str,
        unread: bool = False,
        category: str = "",
        before: str = "",
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> dict:
        limit = max(1, min(limit, 100))
        cursor = _cursor(before)
        with db.tx() as conn:
            _me(conn, principal_id)
            permitted = viewer_permitted(conn, principal_id)
            out: list[dict] = []
            more = True
            vis_cache: dict[tuple[Any, ...], bool] = {}
            for _i in range(10):
                rows = conn.execute(
                    f"""select n.*, s.name as space_name from notification n left join space s using (space_id)
                        where n.principal_id = %(pid)s and n.cleared_at is null and (not %(unread)s or n.read_at is null)
                          and (%(at)s::timestamptz is null or (n.updated_at, n.notification_id) < (%(at)s, %(id)s)) and {VISIBLE_SQL}
                        order by n.updated_at desc, n.notification_id desc limit %(limit)s""",
                    {
                        "pid": principal_id,
                        "unread": unread,
                        "at": cursor[0],
                        "id": cursor[1],
                        "permitted": sorted(permitted),
                        "limit": limit + 1,
                    },
                ).fetchall()
                out += [
                    r
                    for r in rows
                    if (not category or category_of(r["kind"], r["severity"]) == category)
                    and approval_notification_visible(conn, r, for_delivery=False, cache=vis_cache)
                ]
                more = len(rows) > limit
                if not more or len(out) > limit:
                    break
                cursor = (rows[-1]["updated_at"], rows[-1]["notification_id"])
            items = [_shown(n, permitted) for n in out[:limit]]
            if len(out) > limit:
                cursor, more = (out[limit - 1]["updated_at"], out[limit - 1]["notification_id"]), True
        return {
            "items": items,
            "next": f"{cursor[0].isoformat()}~{cursor[1]}" if more and cursor[0] else None,
        }

    @router.post("/v1/notifications/mark")
    def mark(body: MarkIn, _=EdgeOrCoreCaller) -> dict:
        where, value = "false", {}
        if body.all:
            where = "true"
        elif body.ids:
            where, value = "notification_id = any(%(ids)s)", {"ids": body.ids}
        elif body.approval_id:
            where, value = (
                "source ->> 'approval_id' = %(a)s and source ? 'approval_id'",
                {"a": body.approval_id},
            )
        elif body.link:
            where, value = "link = %(link)s", {"link": body.link}
        change = {
            "read": "read_at = coalesce(read_at, now())",
            "unread": "read_at = null",
            "clear": "cleared_at = now(), read_at = coalesce(read_at, now())",
        }[body.action]
        still = {"read": "read_at is null", "unread": "read_at is not null", "clear": "true"}[body.action]
        with db.tx() as conn:
            _me(conn, body.principal_id)
            rows = conn.execute(
                f"""update notification set {change}
                    where principal_id = %(pid)s and cleared_at is null and {still} and {where}
                    returning source ->> 'message_id' as message_id, kind""",
                {"pid": body.principal_id, **value},
            ).fetchall()
            seen = [r["message_id"] for r in rows if r["kind"] == "mention" and r["message_id"]]
            if seen and body.action != "unread":
                conn.execute(
                    "update message_mention set read_at = now() where principal_id = %s and message_id = any(%s) and read_at is null",
                    (body.principal_id, seen),
                )
            if body.approval_id and body.action == "read":
                a = load_approval(conn, body.approval_id)
                if a and a["status"] != "pending":
                    settle_approval(conn, a, approval_outcome(conn, a).rstrip("."))
            if rows:
                hub.publish_space_event(user_channel(body.principal_id), "read", conn=conn)
        return {"changed": len(rows)}

    @router.get("/v1/unread")
    def unread(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _me(conn, principal_id)
            return {**summary(conn, principal_id), "cap": CAP}

    @router.post("/v1/spaces/{space_id}/read-state")
    def set_read_state(space_id: str, body: RoomIn, _=EdgeOrCoreCaller) -> dict:
        """Read up to a message, mark unread from one, read a thread, or mute."""
        with db.tx() as conn:
            _me(conn, body.principal_id)
            return mark_room(
                conn,
                body.principal_id,
                space_id,
                message_id=body.message_id,
                unread=body.unread,
                muted=body.muted,
                thread_root_id=body.thread_root_id,
            )

    @router.get("/v1/me/live-stream")
    async def person_live_stream(viewer: str, _=EdgeOrCoreCaller):
        """Tells one person's browsers that something of theirs changed. It carries no content: they fetch it again."""

        def _rooms() -> tuple[dict[str, int], frozenset[int]] | None:
            with db.tx() as conn:
                try:
                    _me(conn, viewer)
                except HTTPException:
                    return None
                rows = conn.execute(
                    """select s.space_id, s.kind, m.joined_epoch
                       from space_member m join space s using (space_id)
                       where m.principal_id = %s""",
                    (viewer,),
                ).fetchall()
                floors = {
                    r["space_id"]: (int(r["joined_epoch"]) if r["kind"] == "private" else 0) for r in rows
                }
                floors[user_channel(viewer)] = 0
                floors[GLOBAL_FEATURES_CHANNEL] = 0
                return floors, viewer_permitted(conn, viewer)

        def _visible_what(ev: dict, floors: dict[str, int], permitted: frozenset[int]) -> str:
            sid = str(ev.get("space_id") or "")
            if sid == GLOBAL_FEATURES_CHANNEL:
                return "rooms" if ev.get("kind") == "joinable" else "features"
            if sid and not sid.startswith("user:"):
                floor = floors.get(sid)
                if floor is None:
                    return ""
                ev_ep = ev.get("_vis_epoch") if isinstance(ev.get("_vis_epoch"), int) else ev.get("epoch")
                if isinstance(ev_ep, int) and ev_ep < floor:
                    return ""
                ev_labels = ev.get("_vis_labels")
                if ev_labels and not label_set_readable(ev_labels, permitted):
                    return ""
            return _what(ev)

        checked_at = clock.monotonic()
        initial = await asyncio.to_thread(_rooms)
        if initial is None:
            raise HTTPException(404, "unknown person")
        floors_now, permitted_now = [initial[0]], [initial[1]]
        q, follow, unsub = hub.subscribe_changes(set(floors_now[0]))

        async def _gen():
            check_every, keepalive_every = 5.0, 10.0
            unsure = False
            last_check, last_sent, anyway_after = checked_at, clock.monotonic(), backstop()
            unwake = watch.wake(viewer, q)
            try:
                yield 'data: {"type":"changed","what":["all"]}\n\n'
                while True:
                    evs: list[dict] = []
                    try:
                        evs.append(await asyncio.wait_for(q.get(), timeout=2.0))
                        await asyncio.sleep(0.15)
                        while not q.empty():
                            evs.append(q.get_nowait())
                    except TimeoutError:
                        pass
                    what = {_visible_what(ev, floors_now[0], permitted_now[0]) for ev in evs}
                    now = clock.monotonic()
                    unsure = unsure or any(
                        ev.get("_vis_labels") and not label_set_readable(ev["_vis_labels"], permitted_now[0])
                        for ev in evs
                    )
                    if (
                        watch.due(viewer, last_check, alone_every=check_every, backstop=anyway_after)
                        or ("rooms" in what and not watch.fresh())
                        or (unsure and now - last_check >= check_every)
                    ):
                        began = clock.monotonic()
                        wanted = await asyncio.to_thread(_rooms)
                        last_check, unsure = began, False
                        if wanted is None:
                            yield 'data: {"type":"revoked"}\n\n'
                            return
                        new_floors, new_permitted = wanted
                        if set(new_floors) != set(floors_now[0]):
                            follow(set(new_floors))
                            what.add("rooms")
                        elif new_permitted != permitted_now[0]:
                            what |= {"rooms", "pending"}
                        floors_now[0], permitted_now[0] = new_floors, new_permitted
                        what |= {_visible_what(ev, new_floors, new_permitted) for ev in evs}
                    if "pending" in what:
                        what.add("rooms")
                    what.discard("")
                    if what:
                        last_sent = clock.monotonic()
                        yield f"data: {json.dumps({'type': 'changed', 'what': sorted(what)}, separators=(',', ':'))}\n\n"
                    elif now - last_sent >= keepalive_every:
                        last_sent = now
                        yield ": keepalive\n\n"
            finally:
                unwake()
                unsub()

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    def _settings(conn, principal_id: str) -> dict:
        pref, firm, reach = (
            preferences(conn, principal_id),
            firm_channels(conn),
            reachable(conn, principal_id),
        )
        accounts = {
            r["provider"]: r["external_name"]
            for r in conn.execute(
                "select provider, external_name from chat_account where principal_id = %s and unlinked_at is null",
                (principal_id,),
            ).fetchall()
        }
        return {
            "categories": [
                {"id": c, "name": name, "channels": {ch: wants(pref, c, ch) for ch in OUTSIDE}}
                for c, name, _ in CATEGORIES
            ],
            "channels": [
                {
                    "id": ch,
                    "reachable": reach[ch],
                    "account": accounts.get(ch, ""),
                    "bot_name": (firm[ch]["chat"] or {}).get("bot_name", ""),
                }
                for ch in OUTSIDE
                if firm[ch]["usable"]
            ],
            "push_key": webpush.public_key() if firm["push"]["usable"] else None,
            "time_zone": pref["time_zone"],
            "quiet_enabled": pref["quiet_enabled"],
            "quiet_start": f"{pref['quiet_start']:%H:%M}",
            "quiet_end": f"{pref['quiet_end']:%H:%M}",
            "urgent_in_quiet": pref["urgent_in_quiet"],
            "brief_enabled": pref["brief_enabled"],
            "brief_time": f"{pref['brief_time']:%H:%M}",
            "brief_days": pref["brief_days"],
            "brief_channels": [c for c in pref["brief_channels"] if c in OUTSIDE],
            "brief_when_empty": pref["brief_when_empty"],
            "next_brief_at": pref["next_brief_at"] if pref["brief_enabled"] else None,
        }

    @router.get("/v1/notification-settings")
    def get_settings(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _me(conn, principal_id)
            return _settings(conn, principal_id)

    @router.put("/v1/notification-settings")
    def put_settings(body: PreferencesIn, _=EdgeOrCoreCaller) -> dict:
        new = body.model_dump(exclude_none=True, exclude={"principal_id", "only_if_unset"})
        with db.tx() as conn:
            _me(conn, body.principal_id)
            old = preferences(conn, body.principal_id, for_update=True)
            if "time_zone" in new:
                tz = new["time_zone"].strip()
                if body.only_if_unset and old["time_zone"]:
                    new.pop("time_zone")
                elif not _zone_ok(tz):
                    raise HTTPException(400, "unknown time zone")
                else:
                    new["time_zone"] = tz
            if "channels" in new:
                new["channels"] = {
                    c: {**(old["channels"].get(c) or {}), **chosen}
                    for c, chosen in {**old["channels"], **new["channels"]}.items()
                }
            for key in ("quiet_start", "quiet_end", "brief_time"):
                if key in new:
                    new[key] = time.fromisoformat(new[key])
            pref = {**old, **new}
            if pref["brief_enabled"] and not pref["brief_days"]:
                raise HTTPException(400, "choose at least one day for the morning brief")
            conn.execute(
                """update user_preference set notify_channels = %s, time_zone = %s, quiet_enabled = %s, quiet_start = %s,
                          quiet_end = %s, urgent_in_quiet = %s, brief_enabled = %s, brief_time = %s, brief_days = %s,
                          brief_channels = %s, brief_when_empty = %s, next_brief_at = %s
                   where principal_id = %s""",
                (
                    json.dumps(pref["channels"]),
                    pref["time_zone"],
                    pref["quiet_enabled"],
                    pref["quiet_start"],
                    pref["quiet_end"],
                    pref["urgent_in_quiet"],
                    pref["brief_enabled"],
                    pref["brief_time"],
                    pref["brief_days"],
                    pref["brief_channels"],
                    pref["brief_when_empty"],
                    next_brief(pref, datetime.now(UTC)),
                    body.principal_id,
                ),
            )
            return _settings(conn, body.principal_id)

    @router.post("/v1/push-subscriptions", status_code=201)
    def add_push(body: PushIn, _=EdgeOrCoreCaller) -> dict:
        if not webpush.endpoint_ok(body.endpoint) or not webpush.keys_ok(body.p256dh, body.auth):
            raise HTTPException(400, "this browser’s push service isn’t supported")
        with db.tx() as conn:
            _me(conn, body.principal_id)
            from session_svc.features.features import is_feature_enabled

            if not is_feature_enabled(conn, "external_notifications", body.principal_id):
                raise HTTPException(
                    403, "External notification channels are disabled by feature flag policy."
                )
            if not firm_channels(conn)["push"]["usable"]:
                raise HTTPException(409, "push notifications are not available")
            row = conn.execute(
                """insert into push_subscription (subscription_id, principal_id, endpoint, p256dh, auth, device)
                   values (%s, %s, %s, %s, %s, %s)
                   on conflict (endpoint) do update set principal_id = excluded.principal_id, p256dh = excluded.p256dh,
                     auth = excluded.auth, device = excluded.device returning subscription_id""",
                (new_id("psh"), body.principal_id, body.endpoint, body.p256dh, body.auth, body.device),
            ).fetchone()
            conn.execute(
                """delete from push_subscription where principal_id = %s and subscription_id not in (
                     select subscription_id from push_subscription where principal_id = %s
                     order by coalesce(last_ok_at, created_at) desc limit 10)""",
                (body.principal_id, body.principal_id),
            )
        return {"subscription_id": row["subscription_id"]}

    @router.post("/v1/push-subscriptions/remove")
    def remove_push(body: PushIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            n = conn.execute(
                "delete from push_subscription where principal_id = %s and endpoint = %s",
                (body.principal_id, body.endpoint),
            ).rowcount
        return {"removed": n}

    @router.get("/v1/morning-brief")
    def morning_brief(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _me(conn, principal_id)
            return build_brief(conn, principal_id)

    @router.post("/v1/notifications/unsubscribe")
    def unsubscribe(body: UnsubscribeIn, _=EdgeOrCoreCaller) -> dict:
        """Works without signing in, from the link in an email. It can only ever turn email off."""
        with db.tx() as conn:
            row = conn.execute(
                """select principal_id, payload ->> 'what' as what from ephemeral_token
                   where kind = 'notify_unsubscribe' and token_key = %s and expires_at > now()""",
                (hashlib.sha256(body.token.encode()).hexdigest(),),
            ).fetchone()
            if not row:
                raise HTTPException(404, "this link has expired")
            preferences(conn, row["principal_id"], for_update=True)
            if row["what"] == "brief":
                conn.execute(
                    "update user_preference set brief_channels = array_remove(brief_channels, 'email') where principal_id = %s",
                    (row["principal_id"],),
                )
            else:
                off = json.dumps({c: {"email": False} for c, _, _ in CATEGORIES})
                conn.execute(
                    """update user_preference p set notify_channels = (
                         select jsonb_object_agg(o.key, coalesce(p.notify_channels -> o.key, '{}'::jsonb) || o.value)
                         from jsonb_each(%s::jsonb) o) where principal_id = %s""",
                    (off, row["principal_id"]),
                )
        return {"what": row["what"]}

    @router.get("/v1/notification-channels")
    def list_channels(viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, viewer, "notifications.manage", "policies.compliance")
            policies = conn.execute(
                "select policy_id, name, owner_tier, division_id, tool_pattern, decide_outside_app from approval_policy where enabled order by name limit 200"
            ).fetchall()
            return {
                "channels": connection_summary(conn),
                "can_edit": can(conn, viewer, "notifications.manage"),
                "policies": [{**p, "can_edit": _owns_policy(conn, viewer, p)} for p in policies],
            }

    @router.patch("/v1/notification-channels/{channel}")
    def patch_channel(
        channel: Literal["push", "email", "teams"], body: ChannelIn, _=EdgeOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            require_permission(conn, body.actor, "notifications.manage")
            conn.execute(
                """update notification_channel set enabled = coalesce(%s, enabled), allow_body = coalesce(%s, allow_body),
                          allow_decisions = coalesce(%s, allow_decisions) and channel = 'teams',
                          updated_by = %s, updated_at = now() where channel = %s""",
                (body.enabled, body.allow_body, body.allow_decisions, body.actor, channel),
            )
            return {"channels": connection_summary(conn)}

    @router.put("/v1/approval-policies/{policy_id}/outside")
    def policy_outside(policy_id: str, body: PolicyOutsideIn, _=EdgeOrCoreCaller) -> dict:
        """Whether this policy's approvals may be decided in Teams. Only the policy's owner can say so."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            p = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown approval policy")
            if not _owns_policy(conn, body.actor, p):
                raise HTTPException(403, "only the policy's owner can change this")
            conn.execute(
                "update approval_policy set decide_outside_app = %s, version = version + 1, updated_at = now() where policy_id = %s",
                (body.allowed, policy_id),
            )
        return {"policy_id": policy_id, "decide_outside_app": body.allowed}

    return router


def _owns_policy(conn, actor: str, p: dict) -> bool:
    if p["owner_tier"] == "division":
        return can_any(conn, actor, "policies.division", "policies.compliance", division_id=p["division_id"])
    return can(conn, actor, f"policies.{p['owner_tier']}")


def _zone_ok(tz: str) -> bool:
    from zoneinfo import ZoneInfo

    try:
        ZoneInfo(tz)
        return bool(tz)
    except (KeyError, ValueError, OSError):
        return False


def _cursor(before: str) -> tuple[datetime | None, str]:
    """Several can arrive in the same instant, so the place in the list is a time and an id."""
    if not before:
        return None, ""
    at, _, ident = before.partition("~")
    try:
        when = datetime.fromisoformat(at)
    except ValueError as exc:
        raise HTTPException(400, "unknown place in the list") from exc
    if when.tzinfo is None:
        raise HTTPException(400, "unknown place in the list")
    return when, ident[:100]


ROOM_KINDS = frozenset({"message", "epoch", "epoch_rotated", "question", "run", "room", "renamed"})


def _what(ev: dict) -> str:
    """Which part of the page to refresh. '' for changes that touch no badge."""
    if ev is WAKE:
        return "rooms"
    kind = str(ev.get("kind") or "")
    sid = str(ev.get("space_id") or "")
    if sid == GLOBAL_FEATURES_CHANNEL or kind == "features":
        return "features"
    if sid.startswith("user:"):
        return "notifications" if kind == "notification" else "read"
    if kind == "approval":
        return "pending"
    return "rooms" if kind in ROOM_KINDS else ""
