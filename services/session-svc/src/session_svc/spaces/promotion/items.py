from __future__ import annotations

from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact
from session_svc.grids.reading import open_grid
from session_svc.grids.runs.ending import stop as stop_grid_runs
from session_svc.spaces.promotion.collecting import (
    _collect_artifact_data,
    _collect_message_data,
    _promote_artifact_row,
    _strip_removed_attachments,
)
from session_svc.spaces.promotion.grid_content import _collect_grid_content, _copy_grid
from session_svc.spaces.promotion.promoted_sources import _load_message_to_promote, _load_promoted_memory
from session_svc.spaces.promotion.promotion import Promotion
from session_svc.spaces.promotion.thread_content import (
    _check_thread_labels,
    _load_thread_messages,
    _save_cleaned_message,
)


def promote_file(p: Promotion, db) -> None:
    found, _space, _member = visible_artifact(p.conn, p.body.item_id, p.body.actor, space_id=p.space_id)
    file, labels, texts, sensitivity_labels, live_row = _collect_artifact_data(
        p.conn, found, space_id=p.space_id, lock=True, check_screened=True
    )
    p.start_from(int(file["epoch"]), file["label_ids"])
    p.check_labels(texts=texts, sensitivity_labels=sensitivity_labels, label_ids=labels)
    _promote_artifact_row(p.conn, file, cur_ep=p.epoch, labels=p.labels, live_row=live_row)
    p.promoted_ids.append(file["artifact_id"])
    p.publish("artifact")


def promote_message(p: Promotion, db) -> None:
    found = _load_message_to_promote(p.conn, p.space_id, p.body, p.room_floor)
    message, labels, texts, sensitivity_labels, files, removed_files = _collect_message_data(
        p.conn, p.space, found, p.body.actor
    )
    p.start_from(int(message["epoch"]), message["label_ids"])
    p.check_labels(texts=texts, sensitivity_labels=sensitivity_labels, label_ids=labels)
    p.promote_older_files(files)
    cleaned = _strip_removed_attachments(message.get("body"), removed_files)
    _save_cleaned_message(p.conn, p.epoch, p.labels, message, cleaned)
    p.promoted_ids.append(message["message_id"])


def promote_thread(p: Promotion, db) -> None:
    messages = _load_thread_messages(p.conn, p.space_id, p.body)
    p.start_from(
        min(int(m["epoch"]) for m in messages),
        {int(label) for m in messages for label in (m["label_ids"] or [])},
    )
    _check_thread_labels(p, messages)


def _lock_grid_parts(conn, grid_id: str) -> tuple[list[dict], list[dict], list[dict]]:
    columns = conn.execute("select * from grid_column where grid_id = %s for update", (grid_id,)).fetchall()
    rows = conn.execute("select * from grid_row where grid_id = %s for update", (grid_id,)).fetchall()
    cells = conn.execute("select * from grid_cell where grid_id = %s for update", (grid_id,)).fetchall()
    return columns, rows, cells


def promote_grid(p: Promotion, db) -> None:
    p.conn.execute(
        """select artifact_id from artifact
           where space_id = %s and artifact_id in (
             select artifact_id from grid_row where grid_id = %s
           )
           order by artifact_id for update""",
        (p.space_id, p.body.item_id),
    ).fetchall()
    grid, grid_space, reader = open_grid(p.conn, p.body.item_id, p.body.actor, lock=True)
    if grid_space["space_id"] != p.space_id:
        raise HTTPException(404, "unknown grid")
    columns, rows, cells = _lock_grid_parts(p.conn, grid["grid_id"])
    p.start_from(min(int(part["epoch"]) for part in (grid, *columns, *rows)), grid["label_ids"])
    texts = [str(grid.get("title") or "")]
    sensitivity_labels: list[str] = []
    labels, files, answers = _collect_grid_content(
        p.conn,
        p.space_id,
        p.readable_labels,
        {int(label) for label in (grid["label_ids"] or [])},
        texts,
        sensitivity_labels,
        reader,
        columns,
        rows,
        cells,
    )
    p.check_labels(texts=texts, sensitivity_labels=sensitivity_labels, label_ids=labels)
    if db is None:
        from session_svc.app import db
    stop_grid_runs(p.conn, db, grid)
    p.promote_older_files(files)
    _copy_grid(p.conn, p.space_id, p.epoch, p.promoted_ids, p.labels, grid, cells, answers)


def promote_memory(p: Promotion, db) -> None:
    memory, labels = _load_promoted_memory(p.conn, p.space_id, p.body, p.min_epoch, p.readable_labels)
    p.start_from(int(memory["epoch"]), memory["label_ids"])
    texts = [str(memory.get("title") or ""), str(memory.get("body") or "")]
    p.check_labels(texts=texts, sensitivity_labels=[], label_ids=labels)
    p.conn.execute(
        """update memory
              set epoch = greatest(epoch, %s),
                  authority = 'data',
                  label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
            where memory_id = %s""",
        (p.epoch, p.labels, memory["memory_id"]),
    )
    p.promoted_ids.append(memory["memory_id"])
    p.publish("memory")
