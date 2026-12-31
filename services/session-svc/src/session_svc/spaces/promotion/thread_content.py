from __future__ import annotations

import json

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_message
from session_svc.spaces.promotion.collecting import (
    _collect_message_data,
    _promote_artifact_row,
    _strip_removed_attachments,
)
from session_svc.spaces.promotion.schemas import PromoteIn, _check_labels_for_promote, _raise_promote_blocked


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


def _check_thread_labels(
    conn, body: PromoteIn, space, min_ep, mine, cur_ep, permitted, promoted_ids: list[str], all_msgs
) -> list[int]:
    combined_labels: set[int] = set()
    combined_texts: list[str] = []
    combined_mips: list[str] = []
    attached_by_id: dict[str, dict] = {}
    removed_by_msg: dict[str, set[str]] = {}
    locked_msgs: list[dict] = []
    for m in all_msgs:
        if int(m["epoch"]) < min_ep or not label_set_readable(m["label_ids"], mine):
            _raise_promote_blocked()
        if m["kind"] in ("chat", "agent", "task"):
            lm, ml, mt, mm, arts, rm_ids = _collect_message_data(conn, space, m, body.actor)
            locked_msgs.append(lm)
            combined_labels |= ml
            combined_texts.extend(mt)
            combined_mips.extend(mm)
            if rm_ids:
                removed_by_msg[lm["message_id"]] = rm_ids
            for art in arts:
                attached_by_id[art["artifact_id"]] = art
        else:
            locked_msgs.append(dict(m))
            combined_labels |= set(m["label_ids"] or [])
    final_labels = _check_labels_for_promote(
        conn,
        space=space,
        actor=body.actor,
        cur_ep=cur_ep,
        permitted=permitted,
        texts=combined_texts,
        sensitivity_labels=combined_mips,
        existing_label_ids=combined_labels,
    )
    for art in attached_by_id.values():
        if int(art["epoch"]) < cur_ep:
            art_labels = sorted(set(art["label_ids"] or []) | set(final_labels))
            _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=art_labels)
            promoted_ids.append(art["artifact_id"])
    for m in locked_msgs:
        m_labels = sorted(set(m["label_ids"] or []) | set(final_labels))
        cleaned_body = _strip_removed_attachments(m.get("body"), removed_by_msg.get(m["message_id"], set()))
        if cleaned_body is not None:
            conn.execute(
                """update message
                          set epoch = greatest(epoch, %s),
                              label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                              body = %s::jsonb
                        where message_id = %s""",
                (cur_ep, m_labels, json.dumps(cleaned_body), m["message_id"]),
            )
        else:
            conn.execute(
                """update message
                          set epoch = greatest(epoch, %s),
                              label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                        where message_id = %s""",
                (cur_ep, m_labels, m["message_id"]),
            )
        promoted_ids.append(m["message_id"])
    return final_labels
