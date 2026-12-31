from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.live.hub.live_hub import hub
from session_svc.notifications.access import _me
from session_svc.notifications.delivery.sending import use_database
from session_svc.notifications.delivery.visibility import approval_notification_visible
from session_svc.notifications.event_notices.settling import load_approval, settle_approval
from session_svc.notifications.notify import user_channel
from session_svc.notifications.preferences import category_of
from session_svc.notifications.presentation import _cursor, _shown
from session_svc.notifications.schemas import MarkIn, RoomIn
from session_svc.spaces.read_state import CAP, VISIBLE_SQL, mark_room, summary
from session_svc.teams.bridge.cards import approval_outcome
from session_svc.teams.chat.router import build_chat_router


def _mark(body: MarkIn, db: Database) -> dict:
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


def _set_read_state(space_id: str, body: RoomIn, db: Database) -> dict:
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


def add_inbox_routes(router: APIRouter, db: Database) -> None:
    use_database(db)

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
        return _mark(body, db)

    @router.get("/v1/unread")
    def unread(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _me(conn, principal_id)
            return {**summary(conn, principal_id), "cap": CAP}

    @router.post("/v1/spaces/{space_id}/read-state")
    def set_read_state(space_id: str, body: RoomIn, _=EdgeOrCoreCaller) -> dict:
        """Read up to a message, mark unread from one, read a thread, or mute."""
        return _set_read_state(space_id, body, db)
