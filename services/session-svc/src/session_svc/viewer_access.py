"""Single source of truth for whether one person may see one room, message, thread, task, or file.

Every check here enforces:
1. Active account (`principal.active = true`).
2. Real-time expiry of overdue wall-crossings (`expire_wall_crossings`).
3. Current room membership (`space_member`) and private-room `joined_epoch` floor.
4. Live label entitlements (`viewer_permitted` + `label_set_readable`).
5. Thread-root visibility: a reply or task under `thread_root_id` is hidden whenever its root message is
   pre-join or carries labels the viewer cannot read.

Anything a person may not see looks like it doesn't exist (404), except an inactive account (403) or
endpoints that explicitly preserve 403 for non-members.
"""

from __future__ import annotations

from collections.abc import Iterable

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from .compliance import expire_wall_crossings


def require_active_principal(conn, principal_id: str, *, allow_service: bool = False) -> dict:
    """Return the principal row if it exists and is active; otherwise 404 (missing) or 403 (inactive)."""
    person = conn.execute(
        "select * from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not person:
        raise HTTPException(404, "unknown principal")
    if not person.get("active", True) or (person.get("is_service") and not allow_service):
        raise HTTPException(403, "account is inactive")
    return person


def room_scope(
    conn,
    space_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
    not_member_detail: str = "unknown space",
    with_labels: bool = True,
    expire_all_in_space: bool = False,
) -> tuple[dict, int, set[int]]:
    """The room, the first epoch ``viewer`` may see in it, and the labels they can read."""
    person = conn.execute(
        "select active from principal where principal_id = %s",
        (viewer,),
    ).fetchone()
    if not person:
        raise HTTPException(404, "unknown space")
    if not person.get("active", True):
        raise HTTPException(403, "account is inactive")
    space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if not space:
        raise HTTPException(404, "unknown space")
    if expire_all_in_space:
        expire_wall_crossings(conn, space_id=space_id)
    else:
        expire_wall_crossings(conn, space_id=space_id, principal_id=viewer)
    member = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space_id, viewer),
    ).fetchone()
    if not member:
        raise HTTPException(not_member_status, not_member_detail)
    min_epoch = int(member["joined_epoch"]) if space["kind"] == "private" else 0
    mine = set(viewer_permitted(conn, viewer)) if with_labels else set()
    return space, min_epoch, mine


def thread_root_visible(
    conn,
    space: dict,
    min_epoch: int,
    mine: set[int],
    thread_root_id: str | None,
) -> bool:
    """True when ``thread_root_id`` is None or names a top-level root message visible in ``(space, min_epoch, mine)``."""
    if not thread_root_id:
        return True
    root = conn.execute(
        """select epoch, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space["space_id"]),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
        return False
    if root["epoch"] < min_epoch:
        return False
    return label_set_readable(root["label_ids"], mine)


def hidden_thread_roots(
    conn,
    space: dict,
    min_epoch: int,
    mine: set[int],
    root_ids: Iterable[str | None],
) -> set[str]:
    """Batch version of ``thread_root_visible``: returns the subset of ``root_ids`` this viewer may NOT see."""
    wanted = {rid for rid in root_ids if rid}
    if not wanted:
        return set()
    rows = conn.execute(
        """select message_id, epoch, label_ids, thread_root_id from message
           where space_id = %s and message_id = any(%s)""",
        (space["space_id"], sorted(wanted)),
    ).fetchall()
    visible: set[str] = set()
    for r in rows:
        if (
            r["thread_root_id"] is None
            and r["epoch"] >= min_epoch
            and label_set_readable(r["label_ids"], mine)
        ):
            visible.add(r["message_id"])
    return wanted - visible


def live_thread_visibility(conn, space_id: str, thread_root_id: str | None) -> tuple[int | None, list[int]]:
    """Return ``(root_epoch, root_label_ids)`` for live-stream filtering. Missing roots return ``(-1, [])``."""
    if not thread_root_id:
        return None, []
    root = conn.execute(
        """select epoch, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space_id),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
        return -1, []
    return int(root["epoch"]), list(root["label_ids"] or [])


def visible_thread(
    conn,
    space_id: str,
    thread_root_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
) -> tuple[dict, dict, int, set[int]]:
    """Return ``(root_message, space, min_epoch, mine)`` if ``viewer`` may see the thread; otherwise 404/403."""
    try:
        space, min_epoch, mine = room_scope(
            conn, space_id, viewer, not_member_status=not_member_status, not_member_detail="unknown thread"
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown thread") if exc.status_code == 404 else exc from None
    root = conn.execute(
        """select message_id, epoch, author, kind, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space_id),
    ).fetchone()
    if (
        not root
        or root["thread_root_id"] is not None
        or root["epoch"] < min_epoch
        or not label_set_readable(root["label_ids"], mine)
    ):
        raise HTTPException(404, "unknown thread")
    return root, space, min_epoch, mine


def message_visible_in_scope(
    conn,
    space: dict,
    min_epoch: int,
    mine: set[int],
    msg: dict | None,
) -> bool:
    """True when ``msg`` (and its thread root, if any) is readable in ``(space, min_epoch, mine)``."""
    if not msg or msg["space_id"] != space["space_id"]:
        return False
    if msg["epoch"] < min_epoch or not label_set_readable(msg["label_ids"], mine):
        return False
    return thread_root_visible(conn, space, min_epoch, mine, msg.get("thread_root_id"))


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
    art = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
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
