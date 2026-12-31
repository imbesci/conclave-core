from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _principal
from session_svc.spaces.promotion.items import (
    promote_file,
    promote_grid,
    promote_memory,
    promote_message,
    promote_thread,
)
from session_svc.spaces.promotion.promoted_sources import _announce_promotion
from session_svc.spaces.promotion.promotion import AlreadyCurrent, Promotion
from session_svc.spaces.promotion.schemas import PromoteIn

_PROMOTE = {
    "artifact": promote_file,
    "message": promote_message,
    "thread": promote_thread,
    "grid": promote_grid,
    "memory": promote_memory,
}


def _start_promotion(conn, space_id: str, body: PromoteIn) -> Promotion:
    space = conn.execute("select * from space where space_id = %s for no key update", (space_id,)).fetchone()
    if not space:
        raise HTTPException(404, "unknown space")
    if space["kind"] != "private":
        raise HTTPException(400, "only private rooms have pre-join items to promote")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this room is closed or archived")
    _space, min_epoch, readable_labels = room_scope(
        conn, space_id, body.actor, not_member_status=403, not_member_detail="not a member"
    )
    epoch = int(space["current_epoch"])
    room_floor = _room_file_min_epoch(conn, space)
    current = epoch_info(conn, space_id, epoch)
    return Promotion(
        conn,
        space,
        body,
        epoch=epoch,
        room_floor=room_floor,
        min_epoch=min_epoch,
        readable_labels=readable_labels,
        permitted_labels=set(current["permitted_label_ids"]) if current else set(),
    )


def promote_item_in_tx(conn, space_id: str, body: PromoteIn, *, db: Database | None = None) -> dict[str, Any]:
    promotion = _start_promotion(conn, space_id, body)
    conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
    actor = _principal(conn, body.actor)
    try:
        _PROMOTE[body.kind](promotion, db)
    except AlreadyCurrent as current:
        return {
            "promoted": False,
            "already_current": True,
            "space_id": space_id,
            "kind": body.kind,
            "item_id": body.item_id,
            "epoch": promotion.epoch,
            "label_ids": current.label_ids,
        }
    return _announce_promotion(
        conn,
        space_id,
        body,
        promotion.epoch,
        actor,
        promotion.promoted_ids,
        promotion.from_epoch,
        promotion.labels,
    )
