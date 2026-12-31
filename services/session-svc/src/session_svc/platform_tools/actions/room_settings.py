from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import HTTPException
from pydantic import BeforeValidator, StringConstraints

from session_svc.governance.content_guard.checking import check_text_dlp_global
from session_svc.live.hub.live_hub import hub
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.actions.database import _current_database
from session_svc.platform_tools.making.audience import _audience, _target
from session_svc.platform_tools.making.inputs import Input, Named, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.membership.lookups import _advisory_lock_key, _space
from session_svc.spaces.promotion.promoting import promote_item_in_tx
from session_svc.spaces.promotion.schemas import PromoteIn


class UpdateRoomIn(Input):
    room: Named = ""
    name: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=120)] | None = None
    archived: bool | None = None


def _update_room_find(conn, ask: Ask) -> dict:
    if ask.args.room:
        linked = ask.args.room
        found = [
            r
            for r in ask.who.rooms.values()
            if r.space_id == linked or r.name.strip().casefold() == linked.casefold()
        ]
        if not found:
            raise HTTPException(404, "unknown room")
        if len(found) > 1:
            raise HTTPException(409, "more than one room has that name; pass its space_id")
        return {"space_id": found[0].space_id}
    return {"space_id": ask.space["space_id"]}


def _update_room_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    if ask.args.name is None and ask.args.archived is None:
        raise HTTPException(422, "specify name and/or archived")
    space = conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()
    if not space or space["kind"] != "personal" or space["created_by"] != person:
        raise HTTPException(403, "only your own personal sessions can be renamed or archived here")
    if ask.args.name is not None:
        cleaned = ask.args.name.strip()
        if not cleaned:
            raise HTTPException(400, "session name cannot be empty")
        check_text_dlp_global(conn, actor=person, texts=[cleaned], allowed_space=space)
    if ask.args.archived is True and space.get("archived_at") is None:
        others = conn.execute(
            """select count(*)::int as cnt from space s join space_member m using (space_id)
               where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null and s.space_id <> %s""",
            (person, space["space_id"]),
        ).fetchone()["cnt"]
        if others < 1:
            raise HTTPException(400, "cannot archive your only active personal session")
    changes = []
    if ask.args.name is not None:
        changes.append(("New name", ask.args.name.strip()))
    if ask.args.archived is not None:
        changes.append(("Archive", "Yes" if ask.args.archived else "Unarchive"))
    return Proposal(
        [("Session", space["name"]), *changes],
        f"Update session '{space['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _update_room_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space_id = plan["space_id"]
    space = _space(conn, space_id, for_update=True)
    if space["kind"] != "personal" or space["created_by"] != person:
        raise HTTPException(403, "only your own personal sessions can be renamed or archived here")
    new_name = space["name"]
    new_custom = bool(space.get("title_customized"))
    new_source = space.get("title_source") or ("user" if new_custom else "default")
    if ask.args.name is not None:
        cleaned = ask.args.name.strip()[:120]
        if not cleaned:
            raise HTTPException(400, "session name cannot be empty")
        check_text_dlp_global(conn, actor=person, texts=[cleaned], allowed_space=space)
        new_name, new_custom, new_source = cleaned, True, "user"
    if ask.args.archived is True and space.get("archived_at") is None:
        conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(f"personal_archive:{person}"),))
        others = conn.execute(
            """select count(*)::int as cnt from space s join space_member m using (space_id)
               where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null and s.space_id <> %s""",
            (person, space_id),
        ).fetchone()["cnt"]
        if others < 1:
            raise HTTPException(400, "cannot archive your only active personal session")
        cancelled = conn.execute(
            "update task set status = 'cancelled', ended_at = now() where space_id = %s and status = 'running' and task_id <> %s returning task_id",
            (space_id, ask.task["task_id"]),
        ).fetchall()
        if cancelled:
            conn.execute(
                "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                ([r["task_id"] for r in cancelled],),
            )
        conn.execute(
            "update space set name = %s, title_customized = %s, title_source = %s, archived_at = now() where space_id = %s",
            (new_name, new_custom, new_source, space_id),
        )
    elif ask.args.archived is False:
        conn.execute(
            "update space set name = %s, title_customized = %s, title_source = %s, archived_at = null where space_id = %s",
            (new_name, new_custom, new_source, space_id),
        )
    else:
        conn.execute(
            "update space set name = %s, title_customized = %s, title_source = %s where space_id = %s",
            (new_name, new_custom, new_source, space_id),
        )
    updated = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if updated["name"] != space["name"]:
        hub.publish_space_event(space_id, "renamed", epoch=int(updated["current_epoch"]), conn=conn)
    return (
        "space",
        space_id,
        {"space_id": space_id, "name": updated["name"], "archived": updated.get("archived_at") is not None},
    )


class PromoteItemIn(Input):
    kind: Literal["artifact", "message", "thread", "grid", "memory"]
    item_id: ShortStr
    room: Named = ""


def _promote_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"], "kind": ask.args.kind, "item_id": ask.args.item_id}


def _promote_card(conn, ask: Ask, plan: dict) -> Proposal:
    room = conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()
    if not room or room["kind"] != "private":
        raise HTTPException(400, "only private rooms have pre-join items to promote")
    seen_by, plan["people"] = _audience(conn, ask, room)
    return Proposal(
        [("Room", room["name"]), ("Item", f"{plan['kind']} {plan['item_id']}"), ("Who will see it", seen_by)],
        f"Promote pre-join {plan['kind']} '{plan['item_id']}' into the current epoch of '{room['name']}'.",
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _promote_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    res = promote_item_in_tx(
        conn,
        plan["space_id"],
        PromoteIn(actor=ask.who.principal_id, kind=plan["kind"], item_id=plan["item_id"]),
        db=_current_database(),
    )
    return plan["kind"], plan["item_id"], res
