from __future__ import annotations

from collections.abc import Iterable

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import room_scope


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


def live_thread_visibility(
    conn,
    space_id: str,
    thread_root_id: str | None,
    *,
    prefetched: bool = False,
    root_epoch: int | None = None,
    root_label_ids: list[int] | None = None,
    root_parent_id: str | None = None,
) -> tuple[int | None, list[int]]:
    """Return ``(root_epoch, root_label_ids)`` for live-stream filtering. Missing roots return ``(-1, [])``."""
    if not thread_root_id:
        return None, []
    if prefetched:
        if root_epoch is None or root_parent_id is not None:
            return -1, []
        return int(root_epoch), list(root_label_ids or [])
    root = conn.execute(
        """select epoch, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space_id),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
        return -1, []
    return int(root["epoch"]), list(root["label_ids"] or [])


def effective_thread_visibility(
    conn,
    space: dict,
    *,
    epoch: int,
    label_ids: Iterable[int] = (),
    thread_root_id: str | None = None,
    task: dict | None = None,
    source_message: dict | None = None,
) -> tuple[int, list[int], str | None]:
    """Single rule for anything produced inside a thread or copied from a message.

    Anything produced inside a thread (or copied from a threaded message) is AT MOST as visible as the
    thread's first message:
    - In ``private`` rooms, ``epoch`` is clamped to ``min(epoch, root.epoch)`` (and ``source_message.epoch``
      when given).
    - ``label_ids`` always includes the union of ``root.label_ids`` (and ``source_message.label_ids`` when
      given).
    - Returns ``(effective_epoch, effective_label_ids, thread_root_id)``.
    """
    eff_epoch = int(epoch)
    eff_labels = {int(x) for x in label_ids}
    root_id = thread_root_id
    if source_message is not None:
        if space["kind"] == "private" and source_message.get("epoch") is not None:
            eff_epoch = min(eff_epoch, int(source_message["epoch"]))
        eff_labels |= {int(x) for x in (source_message.get("label_ids") or [])}
        if not root_id:
            root_id = source_message.get("thread_root_id")
    if task is not None and not root_id:
        root_id = task.get("thread_root_id")
        if not root_id and task.get("root_task_id") and task["root_task_id"] != task.get("task_id"):
            rt = conn.execute(
                "select thread_root_id from task where task_id = %s",
                (task["root_task_id"],),
            ).fetchone()
            if rt:
                root_id = rt.get("thread_root_id")
    if root_id:
        root = conn.execute(
            "select epoch, label_ids, thread_root_id from message where message_id = %s and space_id = %s",
            (root_id, space["space_id"]),
        ).fetchone()
        if root and root["thread_root_id"] is None:
            if space["kind"] == "private":
                eff_epoch = min(eff_epoch, int(root["epoch"]))
            eff_labels |= {int(x) for x in (root["label_ids"] or [])}
        elif space["kind"] == "private":
            eff_epoch = 0
    return eff_epoch, sorted(eff_labels), root_id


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
