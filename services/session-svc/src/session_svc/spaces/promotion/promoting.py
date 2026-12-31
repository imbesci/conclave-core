from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact, visible_message
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.grids.reading import open_grid
from session_svc.grids.runs.ending import stop as stop_grid_runs
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _principal
from session_svc.spaces.promotion.collecting import (
    _collect_artifact_data,
    _collect_message_data,
    _promote_artifact_row,
    _strip_removed_attachments,
)
from session_svc.spaces.promotion.schemas import PromoteIn, _check_labels_for_promote, _raise_promote_blocked
from session_svc.verification.send_gate.provenance import require_verified_message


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


def _collect_grid_content(
    conn,
    space_id: str,
    mine,
    combined_labels: set[int],
    combined_texts: list[str],
    combined_mips: list[str],
    reader,
    cols,
    rows,
    cells,
):
    row_arts: list[dict] = []
    for c in cols:
        if int(c["epoch"]) < reader.floor or not label_set_readable(c["label_ids"], mine):
            _raise_promote_blocked()
        combined_labels |= set(c["label_ids"] or [])
        combined_texts.extend(
            [
                str(c.get("title") or ""),
                str(c.get("question") or ""),
                str(c.get("guidance") or ""),
                *extract_text_values(c.get("options")),
                *extract_text_values(c.get("flag_rule")),
            ]
        )
    for r in rows:
        if int(r["epoch"]) < reader.floor or not label_set_readable(r["label_ids"], mine):
            _raise_promote_blocked()
        combined_labels |= set(r["label_ids"] or [])
        art = conn.execute(
            "select * from artifact where artifact_id = %s and deleted_at is null for update",
            (r["artifact_id"],),
        ).fetchone()
        if not art or int(art["epoch"]) < reader.floor or not label_set_readable(art["label_ids"], mine):
            _raise_promote_blocked()
        locked_art, a_labels, a_texts, a_mips, _live = _collect_artifact_data(
            conn, dict(art), space_id=space_id, lock=False, check_screened=True
        )
        combined_labels |= a_labels
        combined_texts.extend(a_texts)
        combined_mips.extend(a_mips)
        row_arts.append(locked_art)
    active_ans_ids = {aid for ce in cells for aid in (ce.get("answer_id"), ce.get("correction_id")) if aid}
    answers_by_id: dict[str, dict] = {}
    if active_ans_ids:
        ans_rows = conn.execute(
            "select * from grid_answer where answer_id = any(%s)", (sorted(active_ans_ids),)
        ).fetchall()
        for a in ans_rows:
            if int(a["epoch"]) < reader.floor or not label_set_readable(a["label_ids"], mine):
                _raise_promote_blocked()
            combined_labels |= set(a["label_ids"] or [])
            combined_texts.extend(
                [
                    str(a.get("display") or ""),
                    str(a.get("reason") or ""),
                    str(a.get("question") or ""),
                    str(a.get("stated") or ""),
                    *extract_text_values(a.get("value")),
                    *extract_text_values(a.get("reasons")),
                ]
            )
            combined_texts.extend(extract_text_values(a.get("evidence")))
            answers_by_id[a["answer_id"]] = a
    for ce in cells:
        combined_labels |= set(ce["label_ids"] or [])
    return combined_labels, row_arts, answers_by_id


def _copy_grid(
    conn,
    space_id: str,
    cur_ep,
    promoted_ids: list[str],
    final_labels: list[int],
    grid,
    cells,
    answers_by_id: dict[str, dict],
) -> None:
    conn.execute(
        """update grid
                  set epoch = greatest(epoch, %s),
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      updated_at = now()
                where grid_id = %s""",
        (cur_ep, final_labels, grid["grid_id"]),
    )
    conn.execute(
        """update grid_column
                  set epoch = greatest(epoch, %s),
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      updated_at = now()
                where grid_id = %s""",
        (cur_ep, final_labels, grid["grid_id"]),
    )
    conn.execute(
        """update grid_row
                  set epoch = greatest(epoch, %s),
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      changed_txid = pg_current_xact_id()
                where grid_id = %s""",
        (cur_ep, final_labels, grid["grid_id"]),
    )
    new_ans_id_map: dict[str, str] = {}
    for old_id, a in answers_by_id.items():
        if int(a["epoch"]) >= cur_ep:
            new_ans_id_map[old_id] = old_id
            continue
        promoted_ans_id = new_id("gan")
        ans_labels = sorted(set(a["label_ids"] or []) | set(final_labels))
        conn.execute(
            """insert into grid_answer (
                     answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind,
                     question, stated, value, display, confidence, reasons, agent_flag, check_flag,
                     evidence, created_by, reason, task_id, created_at, promoted_from
                   ) values (
                     %s, %s, %s, %s, %s, %s, %s, %s, %s,
                     %s, %s, %s, %s, %s, %s, %s, %s,
                     %s, %s, %s, %s, %s, %s
                   )""",
            (
                promoted_ans_id,
                a["grid_id"],
                a["row_id"],
                a["column_id"],
                a["space_id"],
                cur_ep,
                ans_labels,
                a["attempt"],
                a["kind"],
                a["question"],
                a["stated"],
                json.dumps(a["value"]) if a["value"] is not None else None,
                a["display"],
                a["confidence"],
                a["reasons"] or [],
                a["agent_flag"],
                a["check_flag"],
                json.dumps(a["evidence"] or []),
                a["created_by"],
                a["reason"],
                a["task_id"],
                a["created_at"],
                old_id,
            ),
        )
        new_ans_id_map[old_id] = promoted_ans_id
    for ce in cells:
        next_ans = new_ans_id_map.get(ce["answer_id"], ce["answer_id"]) if ce.get("answer_id") else None
        next_corr = (
            new_ans_id_map.get(ce["correction_id"], ce["correction_id"]) if ce.get("correction_id") else None
        )
        conn.execute(
            """update grid_cell
                      set epoch = greatest(epoch, %s),
                          label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          answer_id = %s,
                          correction_id = %s,
                          changed_txid = pg_current_xact_id()
                    where row_id = %s and column_id = %s""",
            (cur_ep, final_labels, next_ans, next_corr, ce["row_id"], ce["column_id"]),
        )
    promoted_ids.append(grid["grid_id"])
    hub.publish_space_event(
        space_id, "grid", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
    )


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


def promote_item_in_tx(conn, space_id: str, body: PromoteIn, *, db: Database | None = None) -> dict[str, Any]:
    space = conn.execute("select * from space where space_id = %s for no key update", (space_id,)).fetchone()
    if not space:
        raise HTTPException(404, "unknown space")
    if space["kind"] != "private":
        raise HTTPException(400, "only private rooms have pre-join items to promote")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this room is closed or archived")
    _sp_ro, min_ep, mine = room_scope(
        conn, space_id, body.actor, not_member_status=403, not_member_detail="not a member"
    )

    cur_ep = int(space["current_epoch"])
    room_floor = _room_file_min_epoch(conn, space)
    cur_info = epoch_info(conn, space_id, cur_ep)
    permitted = set(cur_info["permitted_label_ids"]) if cur_info else set()
    conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
    actor_row = _principal(conn, body.actor)

    promoted_ids: list[str] = []
    from_epoch = cur_ep
    final_labels: list[int] = []

    if body.kind == "artifact":
        art, _sp, _m = visible_artifact(conn, body.item_id, body.actor, space_id=space_id)
        art, labels, texts, mips, live_row = _collect_artifact_data(
            conn, art, space_id=space_id, lock=True, check_screened=True
        )
        from_epoch = int(art["epoch"])
        if from_epoch >= cur_ep and from_epoch >= room_floor:
            return {
                "promoted": False,
                "already_current": True,
                "space_id": space_id,
                "kind": body.kind,
                "item_id": body.item_id,
                "epoch": cur_ep,
                "label_ids": sorted(art["label_ids"] or []),
            }
        final_labels = _check_labels_for_promote(
            conn,
            space=space,
            actor=body.actor,
            cur_ep=cur_ep,
            permitted=permitted,
            texts=texts,
            sensitivity_labels=mips,
            existing_label_ids=labels,
        )
        _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=final_labels, live_row=live_row)
        promoted_ids.append(art["artifact_id"])
        hub.publish_space_event(
            space_id, "artifact", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
        )

    elif body.kind == "message":
        msg = _load_message_to_promote(conn, space_id, body, room_floor)
        msg, labels, texts, mips, attached_arts, removed_att_ids = _collect_message_data(
            conn, space, msg, body.actor
        )
        from_epoch = int(msg["epoch"])
        if from_epoch >= cur_ep and from_epoch >= room_floor:
            return {
                "promoted": False,
                "already_current": True,
                "space_id": space_id,
                "kind": body.kind,
                "item_id": body.item_id,
                "epoch": cur_ep,
                "label_ids": sorted(msg["label_ids"] or []),
            }
        final_labels = _check_labels_for_promote(
            conn,
            space=space,
            actor=body.actor,
            cur_ep=cur_ep,
            permitted=permitted,
            texts=texts,
            sensitivity_labels=mips,
            existing_label_ids=labels,
        )
        for art in attached_arts:
            if int(art["epoch"]) < cur_ep:
                art_labels = sorted(set(art["label_ids"] or []) | set(final_labels))
                _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=art_labels)
                promoted_ids.append(art["artifact_id"])
        cleaned_body = _strip_removed_attachments(msg.get("body"), removed_att_ids)
        _save_cleaned_message(conn, cur_ep, final_labels, msg, cleaned_body)
        promoted_ids.append(msg["message_id"])

    elif body.kind == "thread":
        all_msgs = _load_thread_messages(conn, space_id, body)
        from_epoch = min(int(m["epoch"]) for m in all_msgs)
        if from_epoch >= cur_ep and from_epoch >= room_floor:
            return {
                "promoted": False,
                "already_current": True,
                "space_id": space_id,
                "kind": body.kind,
                "item_id": body.item_id,
                "epoch": cur_ep,
                "label_ids": sorted({int(x) for m in all_msgs for x in (m["label_ids"] or [])}),
            }
        final_labels = _check_thread_labels(
            conn, body, space, min_ep, mine, cur_ep, permitted, promoted_ids, all_msgs
        )

    elif body.kind == "grid":
        conn.execute(
            """select artifact_id from artifact
               where space_id = %s and artifact_id in (
                 select artifact_id from grid_row where grid_id = %s
               )
               order by artifact_id for update""",
            (space_id, body.item_id),
        ).fetchall()
        grid, g_space, reader = open_grid(conn, body.item_id, body.actor, lock=True)
        if g_space["space_id"] != space_id:
            raise HTTPException(404, "unknown grid")
        cols = conn.execute(
            "select * from grid_column where grid_id = %s for update", (grid["grid_id"],)
        ).fetchall()
        rows = conn.execute(
            "select * from grid_row where grid_id = %s for update", (grid["grid_id"],)
        ).fetchall()
        cells = conn.execute(
            "select * from grid_cell where grid_id = %s for update", (grid["grid_id"],)
        ).fetchall()
        all_epochs = [int(grid["epoch"]), *(int(c["epoch"]) for c in cols), *(int(r["epoch"]) for r in rows)]
        from_epoch = min(all_epochs)
        if from_epoch >= cur_ep and from_epoch >= room_floor:
            return {
                "promoted": False,
                "already_current": True,
                "space_id": space_id,
                "kind": body.kind,
                "item_id": body.item_id,
                "epoch": cur_ep,
                "label_ids": sorted(grid["label_ids"] or []),
            }
        combined_labels = {int(x) for x in (grid["label_ids"] or [])}
        combined_texts: list[str] = [str(grid.get("title") or "")]
        combined_mips: list[str] = []
        combined_labels, row_arts, answers_by_id = _collect_grid_content(
            conn, space_id, mine, combined_labels, combined_texts, combined_mips, reader, cols, rows, cells
        )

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
        if db is None:
            from session_svc.app import db as _app_db

            db = _app_db
        stop_grid_runs(conn, db, grid)
        for art in row_arts:
            if int(art["epoch"]) < cur_ep:
                art_labels = sorted(set(art["label_ids"] or []) | set(final_labels))
                _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=art_labels)
                promoted_ids.append(art["artifact_id"])
        _copy_grid(conn, space_id, cur_ep, promoted_ids, final_labels, grid, cells, answers_by_id)

    elif body.kind == "memory":
        mem_row, mem_labels = _load_promoted_memory(conn, space_id, body, min_ep, mine)
        from_epoch = int(mem_row["epoch"])
        if from_epoch >= cur_ep and from_epoch >= room_floor:
            return {
                "promoted": False,
                "already_current": True,
                "space_id": space_id,
                "kind": body.kind,
                "item_id": body.item_id,
                "epoch": cur_ep,
                "label_ids": sorted(mem_row["label_ids"] or []),
            }
        final_labels = _check_labels_for_promote(
            conn,
            space=space,
            actor=body.actor,
            cur_ep=cur_ep,
            permitted=permitted,
            texts=[str(mem_row.get("title") or ""), str(mem_row.get("body") or "")],
            sensitivity_labels=[],
            existing_label_ids=mem_labels,
        )
        conn.execute(
            """update memory
                  set epoch = greatest(epoch, %s),
                      authority = 'data',
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where memory_id = %s""",
            (cur_ep, final_labels, mem_row["memory_id"]),
        )
        promoted_ids.append(mem_row["memory_id"])
        hub.publish_space_event(
            space_id, "memory", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
        )

    return _announce_promotion(
        conn, space_id, body, cur_ep, actor_row, promoted_ids, from_epoch, final_labels
    )
