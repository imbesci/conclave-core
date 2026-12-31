"""What goes into a grid's Excel file, and filing that file in the room.

Core decides what the exporter may see and fixes the file's labels here, when it hands the content over; the edge only
lays it out. The saved file can't end up with fewer labels than the answers in it.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.files.stored_files import (
    StoredFile,
    can_save_to_room,
    require_room_save,
    room_save_reason,
    save_artifact,
)
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.grids.questions.rules import strip_control_chars
from session_svc.grids.reading import (
    MAX_ROWS,
    VISIBLE_ROWS,
    Reader,
    can_read,
    columns_of,
    open_grid,
    public_column,
    read_rows,
)

QUOTE_CHARS = 300


class ExportIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)


class SavedExportIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    file: StoredFile


def build_grid_export_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/grids/{grid_id}/export")
    def export_content(grid_id: str, body: ExportIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.viewer)
            columns = columns_of(conn, grid_id, reader)
            rows = read_rows(conn, grid_id, reader, limit=MAX_ROWS)
            by_id = {r["row_id"]: r for r in rows}
            labels = {*grid["label_ids"], *(lid for c in columns for lid in c["label_ids"])}
            source_epochs = [int(grid["epoch"]), *(int(c["epoch"]) for c in columns)]
            for r in conn.execute(
                """select r.row_id, r.epoch as row_epoch, a.epoch as file_epoch, r.label_ids || a.label_ids as label_ids
                   from grid_row r join artifact a using (artifact_id)
                   where r.row_id = any(%s)""",
                (list(by_id),),
            ).fetchall():
                labels |= set(r["label_ids"])
                source_epochs.extend((int(r["row_epoch"]), int(r["file_epoch"])))
            for a in conn.execute(
                """select e.row_id, e.column_id, n.epoch, n.label_ids, n.value, n.display, n.evidence, n.reason, n.kind,
                          coalesce(p.display_name, n.created_by) as by
                   from grid_cell e join grid_answer n on n.answer_id = coalesce(e.correction_id, e.answer_id)
                   left join principal p on p.principal_id = n.created_by
                   where e.row_id = any(%(rows)s)
                     and n.epoch between %(floor)s and %(ceiling)s and n.label_ids <@ %(labels)s::int[]""",
                reader.args(grid_id, rows=list(by_id)),
            ).fetchall():
                cell = by_id[a["row_id"]]["cells"].get(a["column_id"])
                if cell is None:
                    continue
                labels |= set(a["label_ids"] or [])
                source_epochs.append(int(a["epoch"]))
                cell |= {"text": a["display"], "value": a["value"]}
                cell["sources"] = [
                    {
                        k: (e.get(k) or "")[:QUOTE_CHARS] if k == "quote" else e.get(k)
                        for k in ("quote", "page", "sheet", "cell")
                    }
                    for e in a["evidence"]
                    if not e.get("missing")
                ]
                if a["kind"] != "agent":
                    cell |= {"by": a["by"], "reason": a["reason"]}
            export_id = new_id("gex")
            export_epoch = min(source_epochs)
            save_reason = grid_export_save_reason(
                conn,
                grid,
                space,
                reader,
                columns=columns,
                labels=labels,
                source_epochs=source_epochs,
            )
            conn.execute("select set_config('conclave.actor', %s, true)", (body.viewer,))
            conn.execute(
                """insert into grid_export (export_id, grid_id, space_id, epoch, label_ids, exported_by)
                   values (%s, %s, %s, %s, %s, %s)""",
                (export_id, grid_id, grid["space_id"], export_epoch, sorted(labels), body.viewer),
            )
            return {
                "export_id": export_id,
                "title": grid["title"],
                "space_id": grid["space_id"],
                "space_name": space["name"],
                "epoch": space["current_epoch"],
                "can_save": not save_reason,
                "save_reason": save_reason,
                "columns": [_export_column(c) for c in columns],
                "rows": rows,
            }

    @router.post("/v1/grids/{grid_id}/exports/{export_id}/saved")
    def file_export(grid_id: str, export_id: str, body: SavedExportIn, _=EdgeOrCoreCaller) -> dict:
        """File the finished workbook in the room, as the next version of the last one from this grid."""
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.viewer, lock=True)
            export = conn.execute(
                "select * from grid_export where export_id = %s and grid_id = %s and exported_by = %s and artifact_id is null",
                (export_id, grid_id, body.viewer),
            ).fetchone()
            if not export:
                raise HTTPException(404, "unknown export")
            source_epoch = min(int(grid["epoch"]), int(export["epoch"]))
            require_room_save(
                conn,
                space,
                source_epoch,
                detail="Someone joined this room after this grid was made, so the file wasn't added to it. Download it instead.",
            )
            last = conn.execute(
                """select a.* from grid_export x join artifact a on a.artifact_id = x.artifact_id
                   where x.grid_id = %s order by a.version desc, a.created_at desc limit 1""",
                (grid_id,),
            ).fetchone()
            usable = last and can_read(reader, last) and last["epoch"] >= _room_file_min_epoch(conn, space)
            saved = save_artifact(
                conn,
                body.file,
                space=space,
                saved_by=body.viewer,
                label_ids=export["label_ids"],
                revises=last if usable else None,
                source_epoch=source_epoch,
                title=f"{grid['title']} (review grid)"[:160],
                source={"feature": "grid", "ref": grid_id},
            )
            conn.execute(
                "update grid_export set artifact_id = %s where export_id = %s",
                (saved["artifact_id"], export_id),
            )
            return saved

    return router


def _export_column(c: dict[str, Any]) -> dict[str, Any]:
    """Export-safe column metadata: strip legacy control characters that Excel/XML cannot hold."""
    col = public_column(c)
    for k in ("title", "question", "unit", "guidance"):
        if isinstance(col.get(k), str):
            col[k] = strip_control_chars(col[k])
    if col.get("options"):
        col["options"] = [strip_control_chars(o) if isinstance(o, str) else o for o in col["options"]]
    if isinstance(col.get("flag_rule"), dict):
        col["flag_rule"] = {
            k: strip_control_chars(v) if isinstance(v, str) else v for k, v in col["flag_rule"].items()
        }
    return col


def grid_export_save_reason(
    conn,
    grid: dict[str, Any],
    space: dict[str, Any],
    reader: Reader,
    *,
    columns: list[dict[str, Any]] | None = None,
    labels: Iterable[int] | None = None,
    source_epochs: list[int] | None = None,
) -> str:
    """One plain sentence if a workbook exported from ``grid`` can't be saved into ``space``, else ``""``."""
    cols = columns if columns is not None else columns_of(conn, grid["grid_id"], reader)
    if source_epochs is None:
        epochs = [int(grid["epoch"]), *(int(c["epoch"]) for c in cols)]
        bounds = conn.execute(
            f"select min(r.epoch) as row_epoch, min(a.epoch) as file_epoch {VISIBLE_ROWS}",
            reader.args(grid["grid_id"]),
        ).fetchone()
        if bounds:
            if bounds["row_epoch"] is not None:
                epochs.append(int(bounds["row_epoch"]))
            if bounds["file_epoch"] is not None:
                epochs.append(int(bounds["file_epoch"]))
    else:
        epochs = [int(e) for e in source_epochs]
    min_floor = _room_file_min_epoch(conn, space)
    item = "this grid was created" if int(grid["epoch"]) < min_floor else "some files in this grid were added"
    lids = list(labels) if labels is not None else list(grid.get("label_ids") or [])
    return room_save_reason(
        conn,
        space,
        *epochs,
        item=item,
        viewer=reader.principal_id or None,
        label_ids=lids,
    )


def _can_save(conn, grid: dict[str, Any], space: dict[str, Any]) -> bool:
    """A file saved now is readable by everyone here now, so a grid from before someone joined can only be downloaded."""
    return can_save_to_room(conn, space, int(grid["epoch"]))
