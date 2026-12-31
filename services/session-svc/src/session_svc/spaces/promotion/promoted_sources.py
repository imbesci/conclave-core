from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_message
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.promotion.schemas import PromoteIn
from session_svc.verification.send_gate.provenance import require_verified_message


def _load_promoted_memory(conn, space_id: str, body: PromoteIn, min_ep, mine):
    peek_mem = conn.execute(
        "select source_message_id from memory where memory_id = %s and space_id = %s",
        (body.item_id, space_id),
    ).fetchone()
    if not peek_mem:
        raise HTTPException(404, "unknown memory")
    src_m = None
    if peek_mem.get("source_message_id"):
        peek_sm = conn.execute(
            "select body from message where message_id = %s",
            (peek_mem["source_message_id"],),
        ).fetchone()
        if peek_sm and isinstance(peek_sm.get("body"), dict):
            sm_aids = sorted(
                {
                    str(att["artifact_id"])
                    for att in (peek_sm["body"].get("attachments") or [])
                    if isinstance(att, dict) and att.get("artifact_id")
                }
            )
            if sm_aids:
                conn.execute(
                    "select artifact_id from artifact where artifact_id = any(%s) and space_id = %s order by artifact_id for update",
                    (sm_aids, space_id),
                ).fetchall()
        src_m = conn.execute(
            "select * from message where message_id = %s for update", (peek_mem["source_message_id"],)
        ).fetchone()
    mem_row = conn.execute(
        "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active' for update",
        (body.item_id, space_id),
    ).fetchone()
    if not mem_row or int(mem_row["epoch"]) < min_ep or not label_set_readable(mem_row["label_ids"], mine):
        raise HTTPException(404, "unknown memory")
    mem_labels = set(mem_row["label_ids"] or [])
    if src_m:
        if isinstance(src_m.get("body"), dict) and (
            src_m["body"].get("released") or src_m["body"].get("no_reshare")
        ):
            raise HTTPException(
                403,
                {
                    "error": "promote_blocked",
                    "reason": "Compliance-released items cannot be promoted to new members.",
                },
            )
        mem_labels |= set(src_m.get("label_ids") or [])
        if src_m.get("kind") == "agent":
            require_verified_message(conn, src_m, target_space_id=space_id)
    return mem_row, mem_labels


def _announce_promotion(
    conn,
    space_id: str,
    body: PromoteIn,
    cur_ep,
    actor_row,
    promoted_ids: list[str],
    from_epoch,
    final_labels: list[int],
) -> dict[str, Any]:
    conn.execute(
        """insert into audit_event (stream, record_id, op, record)
           values ('room_promote', %s, 'promote', %s)""",
        (
            body.item_id,
            json.dumps(
                {
                    "space_id": space_id,
                    "kind": body.kind,
                    "item_id": body.item_id,
                    "actor": body.actor,
                    "from_epoch": from_epoch,
                    "to_epoch": cur_ep,
                    "label_ids": final_labels,
                    "promoted_ids": promoted_ids,
                }
            ),
        ),
    )
    notice_id = new_id("msg")
    actor_name = actor_row.get("display_name") or body.actor
    notice_body = {
        "text": f"{actor_name} promoted a {body.kind} into the current room.",
        "promoted_kind": body.kind,
        "promoted_id": body.item_id,
        "promoted_by": body.actor,
    }
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
           values (%s, %s, %s, 'system', 'event', %s, %s)""",
        (notice_id, space_id, cur_ep, json.dumps(notice_body), final_labels),
    )
    hub.publish_space_event(
        space_id, "message", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
    )
    return {
        "promoted": True,
        "already_current": False,
        "space_id": space_id,
        "kind": body.kind,
        "item_id": body.item_id,
        "from_epoch": from_epoch,
        "epoch": cur_ep,
        "label_ids": final_labels,
        "promoted_count": len(promoted_ids),
        "notice_message_id": notice_id,
    }


def _load_message_to_promote(conn, space_id: str, body: PromoteIn, room_floor):
    msg, msg_space, _m = visible_message(conn, body.item_id, body.actor)
    if msg_space["space_id"] != space_id:
        raise HTTPException(404, "unknown message")
    if msg["kind"] not in ("chat", "agent", "task"):
        raise HTTPException(400, "only chat, task, or agent messages can be promoted")
    if msg.get("thread_root_id"):
        root = conn.execute(
            "select epoch from message where message_id = %s and space_id = %s",
            (msg["thread_root_id"], space_id),
        ).fetchone()
        if root and int(root["epoch"]) < room_floor:
            raise HTTPException(
                409,
                "Promote the thread instead so replies remain attached to their conversation.",
            )
    return msg
