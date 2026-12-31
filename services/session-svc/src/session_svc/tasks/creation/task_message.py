from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id

from session_svc.files.room_files import log_reads
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.lookups import _space


def post_task_message_in_tx(
    conn,
    *,
    space_id: str,
    epoch: int,
    author: str,
    task_id: str,
    body: dict,
    label_ids: list[int] | None = None,
    seed_read_log: bool = True,
) -> str:
    space = _space(conn, space_id, for_update=False)
    is_service = str(author or "").startswith("svc:")
    has_admission = space["kind"] == "private" and bool(space.get("admission"))
    message_labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=None if is_service else author,
        texts=extract_text_values(body),
        existing_label_ids=label_ids or [],
        epoch=epoch,
        enforce_actor=not is_service,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=has_admission,
    )
    if seed_read_log:
        _log_prompt_labels(conn, task_id, message_labels, space if has_admission else None)
    message_id = new_id("msg")
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, task_id, label_ids)
           values (%s, %s, %s, %s, 'task', %s, %s, %s)""",
        (message_id, space_id, epoch, author, json.dumps(body), task_id, message_labels),
    )
    hub.publish_space_event(
        space_id, "message", epoch=epoch, task_id=task_id, vis_labels=message_labels or None, conn=conn
    )
    return message_id


def _log_prompt_labels(
    conn, task_id: str, message_labels: list[int], admission_space: dict[str, Any] | None
) -> None:
    """Log the message's labels as read by the run, unless the run already read them."""
    task = conn.execute("select task_id, root_task_id from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        return
    labels = set(message_labels)
    if admission_space:
        labels |= set(space_admission_labels(conn, admission_space))
    if not labels:
        return
    rows = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s",
        (task["root_task_id"],),
    ).fetchall()
    unread = sorted(labels - {int(row["label_id"]) for row in rows})
    if unread:
        log_reads(conn, task, "prompt", [("prompt", unread, {})])
