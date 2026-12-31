from __future__ import annotations

import json

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_message
from session_svc.spaces.promotion.collecting import (
    _collect_message_data,
    _strip_removed_attachments,
)
from session_svc.spaces.promotion.promotion import Promotion
from session_svc.spaces.promotion.schemas import PromoteIn, _raise_promote_blocked


def _save_cleaned_message(conn, cur_ep, final_labels: list[int], msg, cleaned_body) -> None:
    if cleaned_body is not None:
        conn.execute(
            """update message
                      set epoch = greatest(epoch, %s),
                          label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          body = %s::jsonb
                    where message_id = %s""",
            (cur_ep, final_labels, json.dumps(cleaned_body), msg["message_id"]),
        )
    else:
        conn.execute(
            """update message
                      set epoch = greatest(epoch, %s),
                          label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                    where message_id = %s""",
            (cur_ep, final_labels, msg["message_id"]),
        )


def _load_thread_messages(conn, space_id: str, body: PromoteIn):
    root, root_space, _m = visible_message(conn, body.item_id, body.actor)
    if root_space["space_id"] != space_id or root.get("thread_root_id") is not None:
        raise HTTPException(404, "unknown thread")
    peek_thread = conn.execute(
        """select message_id, body from message
               where space_id = %s and (message_id = %s or thread_root_id = %s)""",
        (space_id, root["message_id"], root["message_id"]),
    ).fetchall()
    thread_aids = sorted(
        {
            str(att["artifact_id"])
            for pm in peek_thread
            if isinstance(pm.get("body"), dict)
            for att in (pm["body"].get("attachments") or [])
            if isinstance(att, dict) and att.get("artifact_id")
        }
    )
    if thread_aids:
        conn.execute(
            "select artifact_id from artifact where artifact_id = any(%s) and space_id = %s order by artifact_id for update",
            (thread_aids, space_id),
        ).fetchall()
    all_msgs = conn.execute(
        """select * from message
               where space_id = %s and (message_id = %s or thread_root_id = %s)
               order by created_at asc, message_id asc
               for update""",
        (space_id, root["message_id"], root["message_id"]),
    ).fetchall()
    return all_msgs


def _check_thread_labels(p: Promotion, messages: list[dict]) -> None:
    """Settle the labels of the thread as a whole, then promote its files and its messages with them."""
    labels: set[int] = set()
    texts: list[str] = []
    sensitivity_labels: list[str] = []
    files: dict[str, dict] = {}
    removed_files: dict[str, set[str]] = {}
    locked: list[dict] = []
    for found in messages:
        if int(found["epoch"]) < p.min_epoch or not label_set_readable(found["label_ids"], p.readable_labels):
            _raise_promote_blocked()
        if found["kind"] not in ("chat", "agent", "task"):
            locked.append(dict(found))
            labels |= set(found["label_ids"] or [])
            continue
        message, its_labels, its_texts, its_sensitivity_labels, its_files, removed = _collect_message_data(
            p.conn, p.space, found, p.body.actor
        )
        locked.append(message)
        labels |= its_labels
        texts.extend(its_texts)
        sensitivity_labels.extend(its_sensitivity_labels)
        removed_files[message["message_id"]] = removed
        files.update((file["artifact_id"], file) for file in its_files)
    p.check_labels(texts=texts, sensitivity_labels=sensitivity_labels, label_ids=labels)
    p.promote_older_files(files.values())
    for message in locked:
        message_labels = sorted(set(message["label_ids"] or []) | set(p.labels))
        removed = removed_files.get(message["message_id"]) or set()
        cleaned = _strip_removed_attachments(message.get("body"), removed)
        _save_cleaned_message(p.conn, p.epoch, message_labels, message, cleaned)
        p.promoted_ids.append(message["message_id"])
