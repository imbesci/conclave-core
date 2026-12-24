"""Whether one person may see one answer or one file. Everything they may not see looks like it doesn't exist."""

from __future__ import annotations

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from .compliance import expire_wall_crossings


def room_scope(conn, space_id: str, viewer: str) -> tuple[dict, int, set[int]]:
    """The room, the first epoch ``viewer`` may see in it, and the labels they can read. 404 for anyone not in it."""
    space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    person = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
    if not space or not person:
        raise HTTPException(404, "unknown space")
    if not person["active"]:
        raise HTTPException(403, "account is inactive")
    expire_wall_crossings(conn, space_id=space_id, principal_id=viewer)
    member = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s", (space_id, viewer)
    ).fetchone()
    if not member:
        raise HTTPException(404, "unknown space")
    return space, member["joined_epoch"] if space["kind"] == "private" else 0, set(viewer_permitted(conn, viewer))


def visible_message(conn, message_id: str, viewer: str) -> tuple[dict, dict, set[int]]:
    msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    return _visible(conn, msg, viewer, "unknown message")


def visible_artifact(conn, artifact_id: str, viewer: str) -> tuple[dict, dict, set[int]]:
    art = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
    return _visible(conn, art, viewer, "unknown artifact")


def _visible(conn, row: dict | None, viewer: str, missing: str) -> tuple[dict, dict, set[int]]:
    if not row:
        raise HTTPException(404, missing)
    try:
        space, min_epoch, mine = room_scope(conn, row["space_id"], viewer)
    except HTTPException as exc:
        raise HTTPException(404, missing) if exc.status_code == 404 else exc from None
    if row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
        raise HTTPException(404, missing)
    return row, space, mine
