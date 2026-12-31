from __future__ import annotations

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import message_visible_in_scope, thread_root_visible


def visible_message(
    conn,
    message_id: str,
    viewer: str,
    *,
    space_id: str | None = None,
    not_member_status: int = 404,
) -> tuple[dict, dict, set[int]]:
    """Return ``(msg, space, mine)`` when ``viewer`` may see ``message_id`` (including its thread root)."""
    msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    if not msg or (space_id is not None and msg["space_id"] != space_id):
        raise HTTPException(404, "unknown message")
    try:
        space, min_epoch, mine = room_scope(
            conn,
            msg["space_id"],
            viewer,
            not_member_status=not_member_status,
            not_member_detail="not a member" if not_member_status == 403 else "unknown message",
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown message") if exc.status_code == 404 else exc from None
    if not message_visible_in_scope(conn, space, min_epoch, mine, msg):
        raise HTTPException(404, "unknown message")
    return msg, space, mine


def visible_task(
    conn,
    task_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
) -> tuple[dict, dict, int, set[int]]:
    """Return ``(task, space, min_epoch, mine)`` when ``viewer`` may see ``task_id`` (including its thread root)."""
    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    try:
        space, min_epoch, mine = room_scope(
            conn,
            task["space_id"],
            viewer,
            not_member_status=not_member_status,
            not_member_detail="not a member" if not_member_status == 403 else "unknown task",
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown task") if exc.status_code == 404 else exc from None
    if task["epoch"] < min_epoch or not thread_root_visible(
        conn, space, min_epoch, mine, task.get("thread_root_id")
    ):
        raise HTTPException(404, "unknown task")
    return task, space, min_epoch, mine


def visible_artifact_scope(
    conn,
    artifact_id: str,
    viewer: str,
    *,
    space_id: str | None = None,
    not_member_status: int = 404,
) -> tuple[dict, dict, int, set[int]]:
    """Return ``(art, space, min_epoch, mine)`` when ``viewer`` may see ``artifact_id``."""
    art = conn.execute(
        "select * from artifact where artifact_id = %s and deleted_at is null", (artifact_id,)
    ).fetchone()
    if not art or (space_id is not None and art["space_id"] != space_id):
        raise HTTPException(404, "unknown artifact")
    try:
        space, min_epoch, mine = room_scope(
            conn,
            art["space_id"],
            viewer,
            not_member_status=not_member_status,
            not_member_detail="not a member" if not_member_status == 403 else "unknown artifact",
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown artifact") if exc.status_code == 404 else exc from None
    if art["epoch"] < min_epoch or not label_set_readable(art["label_ids"], mine):
        raise HTTPException(404, "unknown artifact")
    if (art.get("classification_state") or "ready") != "ready" and art.get("uploaded_by") != viewer:
        raise HTTPException(404, "unknown artifact")
    return art, space, min_epoch, mine


def visible_artifact(
    conn,
    artifact_id: str,
    viewer: str,
    *,
    space_id: str | None = None,
    not_member_status: int = 404,
) -> tuple[dict, dict, set[int]]:
    """Return ``(art, space, mine)`` when ``viewer`` may see ``artifact_id``."""
    art, space, _min_epoch, mine = visible_artifact_scope(
        conn, artifact_id, viewer, space_id=space_id, not_member_status=not_member_status
    )
    return art, space, mine
