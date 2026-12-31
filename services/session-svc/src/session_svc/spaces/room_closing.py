"""Closing a room when its work is done: read-only for everyone, kept for as long as the firm says, and held if need be.

A private room is closed by the person who made it, or by anyone in it once they have left. A division space is closed by
someone who manages that division's spaces. Closing stops the room's runs and automations. The room stays readable to the
people in it, exactly as before; closing never shows it to anyone new. A held room can't be reopened until Compliance
lets it go. Nothing is ever deleted here: a room past its keeping period is only marked as such.
"""

from __future__ import annotations

import json

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import can, require_permission
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.config.platform_settings import (
    append_platform_config,
    latest_platform_config,
    lock_platform_config,
)
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import _event


class ActorIn(BaseModel):
    actor: str


class HoldIn(ActorIn):
    held: bool
    reason: str = Field(default="", max_length=300)


class KeepingIn(ActorIn):
    keep_days: int | None = Field(default=None, ge=1, le=36_500)


def may_close(conn, space: dict, actor: str) -> bool:
    if space["kind"] == "division":
        return can(conn, actor, "spaces.manage", space.get("division_id"))
    if space["kind"] != "private":
        return False
    if space["created_by"] == actor:
        return True
    return not conn.execute(
        "select 1 from space_member where space_id = %s and principal_id = %s",
        (space["space_id"], space["created_by"]),
    ).fetchone()


def closing_state(conn, space: dict, viewer: str | None) -> dict:
    """What the room's own page says about being closed."""
    keep = {"keep_days": latest_platform_config(conn)["room_keep_days"]}
    closed = space.get("closed_by") is not None
    until = None
    if closed and keep and keep["keep_days"]:
        until = conn.execute(
            "select %s::timestamptz + make_interval(days => %s) as t",
            (space["archived_at"], keep["keep_days"]),
        ).fetchone()["t"]
    return {
        "closed_at": space["archived_at"] if closed else None,
        "closed_by": _principal(conn, space["closed_by"])["display_name"] if closed else None,
        "held": space.get("held_at") is not None,
        "keep_until": until,
        "can_close": bool(viewer) and may_close(conn, space, viewer),
    }


def _stop_work(conn, space_id: str) -> None:
    """End everything going on in a closed room, in the usual lock order: launch, task, approval.

    In a transaction of its own, after the closing: a run that is just reporting back holds its task and waits to write
    in the room, so holding the room while waiting for its task would lock both up.
    """
    if not conn.execute(
        "select 1 from space where space_id = %s and closed_by is not null for key share", (space_id,)
    ).fetchone():
        return
    launches = conn.execute(
        """update agent_launch set status = 'cancelled' where space_id = %s and status in ('queued', 'claimed', 'started')
           returning purpose, purpose_ref""",
        (space_id,),
    ).fetchall()
    runs = [r["purpose_ref"] for r in launches if r["purpose"] == "workflow" and r["purpose_ref"]]
    conn.execute(
        "update workflow_run set status = 'cancelled', completed_at = now() where run_id = any(%s) and status in ('queued', 'running')",
        (runs,),
    )
    tasks = conn.execute(
        """update task set status = 'cancelled', ended_at = now() where space_id = %s and status = 'running'
           returning task_id, root_task_id, epoch""",
        (space_id,),
    ).fetchall()
    conn.execute(
        """update approval a set status = 'cancelled', decided_at = now() from task t
           where a.task_id = t.task_id and t.space_id = %s and a.status = 'pending'""",
        (space_id,),
    )
    for root, epoch in {(t["root_task_id"], t["epoch"]) for t in tasks}:
        hub.clear_task(space_id, root, epoch, terminal=True, conn=conn)
    conn.execute(
        "update playbook set schedule_enabled = false, updated_at = now() where space_id = %s and schedule_enabled",
        (space_id,),
    )


def _mine(conn, space_id: str, actor: str) -> dict:
    """The locked room, if ``actor`` is in it (or runs the division it belongs to) and may close it."""
    conn.execute("select 1 from space where space_id = %s for update", (space_id,))
    space = _space(conn, space_id)
    if space["kind"] == "personal":
        raise HTTPException(400, "a chat is archived, not closed")
    if space["kind"] == "private" or not can(conn, actor, "spaces.manage", space.get("division_id")):
        room_scope(conn, space_id, actor)
    else:
        require_permission(conn, actor, "spaces.manage", division_id=space.get("division_id"))
    if not may_close(conn, space, actor):
        raise HTTPException(
            403,
            "only the person who made this room can close or reopen it"
            if space["kind"] == "private"
            else "you need the 'manage division spaces' permission",
        )
    return space


def _close_room(space_id: str, body: ActorIn, db: Database) -> dict:
    with db.tx() as conn:
        space = _mine(conn, space_id, body.actor)
        if space.get("closed_by") is None:
            name = _principal(conn, body.actor)["display_name"]
            _event(conn, space_id, space["current_epoch"], f"{name} closed this room. It can still be read.")
            conn.execute(
                "update space set archived_at = now(), closed_by = %s where space_id = %s",
                (body.actor, space_id),
            )
            hub.publish_space_event(space_id, "epoch", epoch=int(space["current_epoch"]), conn=conn)
        state = closing_state(conn, _space(conn, space_id, for_update=False), body.actor)
    with db.tx() as conn:
        _stop_work(conn, space_id)
    return state


def _reopen_room(space_id: str, body: ActorIn, db: Database) -> dict:
    with db.tx() as conn:
        space = _mine(conn, space_id, body.actor)
        if space.get("held_at") is not None:
            raise HTTPException(409, "this room is on legal hold, so it can't be reopened. Ask Compliance")
        if space.get("closed_by") is not None:
            if space["kind"] == "private" and len(space.get("admission") or []) > 1:
                from conclave_labels import Mode
                from conclave_policy import effective_label_mode

                if effective_label_mode(conn, space) == Mode.STRICT:
                    raise HTTPException(
                        409,
                        "cannot reopen a strict-mode private room with multiple admission alternatives",
                    )
            conn.execute(
                "update space set archived_at = null, closed_by = null where space_id = %s", (space_id,)
            )
            name = _principal(conn, body.actor)["display_name"]
            _event(conn, space_id, space["current_epoch"], f"{name} reopened this room.")
            hub.publish_space_event(space_id, "epoch", epoch=int(space["current_epoch"]), conn=conn)
        return closing_state(conn, _space(conn, space_id, for_update=False), body.actor)


def _closed_rooms(viewer: str, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, viewer, "rooms.hold")
        keep = latest_platform_config(conn)["room_keep_days"]
        rooms = conn.execute(
            """select s.space_id, s.name, s.kind, s.division_id, s.archived_at as closed_at, p.display_name as closed_by,
                          s.held_at, h.display_name as held_by, s.hold_reason,
                          s.archived_at + make_interval(days => %(keep)s::int) as keep_until,
                          coalesce(s.archived_at + make_interval(days => %(keep)s::int) < now(), false) as past_keeping
                   from space s join principal p on p.principal_id = s.closed_by
                   left join principal h on h.principal_id = s.held_by
                   where s.closed_by is not null order by s.archived_at desc limit 1000""",
            {"keep": keep},
        ).fetchall()
        return {"keep_days": keep, "rooms": rooms}


def _set_keeping(body: KeepingIn, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.actor, "rooms.hold")
        lock_platform_config(conn)
        if latest_platform_config(conn)["room_keep_days"] != body.keep_days:
            append_platform_config(
                conn,
                {"room_keep_days": body.keep_days},
                changed_by=body.actor,
                reason="Changed how long closed rooms are kept",
            )
    return {"keep_days": body.keep_days}


def _set_hold(space_id: str, body: HoldIn, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.actor, "rooms.hold")
        space = _space(conn, space_id, for_update=True)
        if space.get("closed_by") is None:
            raise HTTPException(404, "no closed room here")
        if body.held and not body.reason.strip():
            raise HTTPException(400, "say why this room is held")
        conn.execute(
            """update space set held_at = case when %(on)s then coalesce(held_at, now()) end,
                          held_by = case when %(on)s then %(who)s end, hold_reason = case when %(on)s then %(why)s else '' end
                   where space_id = %(id)s""",
            {"on": body.held, "who": body.actor, "why": body.reason.strip(), "id": space_id},
        )
        conn.execute(
            "insert into audit_event (stream, record_id, op, record) values ('legal_hold', %s, %s, %s)",
            (
                space_id,
                "hold" if body.held else "release",
                json.dumps({"space_id": space_id, "actor": body.actor, "reason": body.reason.strip()}),
            ),
        )
    return {"held": body.held}


def build_room_closing_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/close")
    def close_room(space_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict:
        return _close_room(space_id, body, db)

    @router.post("/v1/spaces/{space_id}/reopen")
    def reopen_room(space_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict:
        return _reopen_room(space_id, body, db)

    @router.post("/v1/spaces/{space_id}/exported")
    def exported(space_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict:
        """Put on record that somebody is taking a copy of what they can read in this room."""
        with db.tx() as conn:
            room_scope(conn, space_id, body.actor)
            conn.execute(
                "insert into audit_event (stream, record_id, op, record) values ('room_export', %s, 'export', %s)",
                (space_id, json.dumps({"space_id": space_id, "actor": body.actor})),
            )
        return {"ok": True}

    @router.get("/v1/closed-rooms")
    def closed_rooms(viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Every closed room by name and date, for whoever manages holds. Never what was said in one."""
        return _closed_rooms(viewer, db)

    @router.put("/v1/closed-rooms/keeping")
    def set_keeping(body: KeepingIn, _=EdgeOrCoreCaller) -> dict:
        return _set_keeping(body, db)

    @router.put("/v1/closed-rooms/{space_id}/hold")
    def set_hold(space_id: str, body: HoldIn, _=EdgeOrCoreCaller) -> dict:
        return _set_hold(space_id, body, db)

    return router
