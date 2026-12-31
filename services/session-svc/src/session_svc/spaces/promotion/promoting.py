from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.files.uploads.room_files import _room_file_min_epoch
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
from session_svc.spaces.promotion.grid_content import _collect_grid_content, _copy_grid
from session_svc.spaces.promotion.promoted_sources import (
    _announce_promotion,
    _load_message_to_promote,
    _load_promoted_memory,
)
from session_svc.spaces.promotion.schemas import PromoteIn, _check_labels_for_promote
from session_svc.spaces.promotion.thread_content import (
    _check_thread_labels,
    _load_thread_messages,
    _save_cleaned_message,
)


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
