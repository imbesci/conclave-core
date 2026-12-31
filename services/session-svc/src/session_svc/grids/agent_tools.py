"""Review grids for agents: finding one, and reading its answers with where each came from.

The same checks as for people, using the task's epoch and labels. Every page read goes into ``read_log`` with the labels
of the rows and questions on it, so what an agent writes from a grid carries them, and a person can open what it read.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from conclave_db import Database
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.room_files import AgentsOrCoreCaller, active_task, log_reads
from session_svc.grids.reading import (
    MAX_COLUMNS,
    VISIBLE_ROWS,
    Reader,
    can_read,
    columns_of,
    progress,
    read_rows,
)

ROWS_PER_READ = 40
MAX_CHARS = 14_000


class ListIn(BaseModel):
    query: str = Field(default="", max_length=200)


class ReadIn(BaseModel):
    grid_id: str = Field(min_length=1, max_length=120)
    questions: list[str] = Field(default_factory=list, max_length=MAX_COLUMNS)
    file: str = Field(default="", max_length=200)
    only: Literal["all", "flagged", "not_stated"] = "all"
    from_file: int = Field(default=0, ge=0, le=100_000)


def _reader(conn, task_id: str, tool: str) -> tuple[dict, dict, Reader]:
    task, space, min_epoch, permitted = active_task(conn, task_id)
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked is not None:
        raise HTTPException(403, blocked)
    return task, space, Reader(min_epoch, sorted(permitted), ceiling=int(task["epoch"]))


def build_grid_tools_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/grids/list")
    def list_for_task(task_id: str, body: ListIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, reader = _reader(conn, task_id, "grids.list")
            found = [
                g
                for g in conn.execute(
                    "select * from grid where space_id = %s order by updated_at desc limit 200",
                    (space["space_id"],),
                ).fetchall()
                if can_read(reader, g) and body.query.casefold().strip() in g["title"].casefold()
            ][:20]
            items, reads = [], []
            for g in found:
                columns = columns_of(conn, g["grid_id"], reader)
                done = progress(conn, g["grid_id"], reader)
                items.append(
                    {
                        "id": g["grid_id"],
                        "grid_id": g["grid_id"],
                        "title": g["title"],
                        "questions": [c["title"] for c in columns],
                        "columns": [
                            {
                                "column_id": c["column_id"],
                                "title": c["title"],
                                "answer_type": c["answer_type"],
                            }
                            for c in columns
                        ],
                        "files": done["files"],
                        "files_done": done["files_done"],
                        "flagged": done["flagged"],
                    }
                )
                row_labels = {
                    lid
                    for r in conn.execute(
                        f"select r.label_ids || a.label_ids as label_ids {VISIBLE_ROWS}",
                        reader.args(g["grid_id"]),
                    ).fetchall()
                    for lid in r["label_ids"]
                }
                labels = sorted(
                    {*g["label_ids"], *(lid for c in columns for lid in c["label_ids"]), *row_labels}
                )
                about = f"{g['title']}: {done['files']} files. Questions: " + "; ".join(
                    c["question"] for c in columns
                )
                reads.append(
                    (g["grid_id"], labels, {"kind": "passage", "title": g["title"], "text": about[:4000]})
                )
            log_reads(conn, task, "grids", reads)
            return {"items": items}

    @router.post("/v1/tasks/{task_id}/grids/read")
    def read_for_task(task_id: str, body: ReadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, reader = _reader(conn, task_id, "grids.read")
            grid = conn.execute(
                "select * from grid where grid_id = %s and space_id = %s", (body.grid_id, space["space_id"])
            ).fetchone()
            if not grid or not can_read(reader, grid):
                raise HTTPException(404, "no such grid in this space")
            all_columns = columns_of(conn, grid["grid_id"], reader)
            columns = all_columns
            if body.questions:
                asked = {q.casefold().strip() for q in body.questions}
                columns = [c for c in columns if c["column_id"] in asked or c["title"].casefold() in asked]
                if not columns:
                    raise HTTPException(404, "no such question in this grid")
            wanted = {c["column_id"]: c for c in columns}
            rows = [
                r
                for r in read_rows(conn, grid["grid_id"], reader)
                if body.file.casefold().strip() in r["name"].casefold()
                and (body.only == "all" or any(_picked(r["cells"].get(c), body.only) for c in wanted))
            ]
            lines, items, size, stop_at = [], [], 0, None
            for i, r in enumerate(rows[body.from_file :], body.from_file):
                answers, parts = [], []
                for column_id, c in wanted.items():
                    cell = r["cells"].get(column_id) or {}
                    if body.only != "all" and not _picked(cell, body.only):
                        continue
                    a = _for_agent(c, cell)
                    answers.append(a)
                    parts.append(
                        f"{a['question']}: {a['answer']}"
                        + (f" ({a['where']})" if a.get("where") else "")
                        + (f" [flagged: {a['flag']}]" if a.get("flag") else "")
                    )
                line = f"{r['name']}\n  " + "\n  ".join(parts)
                if items and (size + len(line) > MAX_CHARS or len(items) >= ROWS_PER_READ):
                    stop_at = i
                    break
                size += len(line)
                lines.append(line)
                items.append(
                    {
                        "row_id": r["row_id"],
                        "file": r["name"],
                        "artifact_id": r["artifact_id"],
                        "answers": answers,
                    }
                )
            text = "\n".join(lines) or "No matching answers."
            labels = {*grid["label_ids"], *(lid for c in all_columns for lid in c["label_ids"])}
            for r in conn.execute(
                f"select r.label_ids || a.label_ids as label_ids {VISIBLE_ROWS}",
                reader.args(grid["grid_id"]),
            ).fetchall():
                labels |= set(r["label_ids"])
            ref = f"{grid['grid_id']}#{hashlib.sha256(text.encode()).hexdigest()[:10]}"
            evidence = {
                "kind": "passage",
                "title": grid["title"],
                "heading": f"{len(items)} files",
                "text": text,
            }
            log_reads(conn, task, "grids", [(ref, sorted(labels), evidence)])
            out: dict[str, Any] = {
                "id": ref,
                "grid_id": grid["grid_id"],
                "title": grid["title"],
                "columns": [
                    {
                        "column_id": c["column_id"],
                        "title": c["title"],
                        "answer_type": c["answer_type"],
                    }
                    for c in columns
                ],
                "files_matching": len(rows),
                "items": items,
                "still_running": progress(conn, grid["grid_id"], reader)["open"] > 0,
            }
            if stop_at is not None:
                out["next_file"] = stop_at
            return out

    return router


def _picked(cell: dict | None, only: str) -> bool:
    if not cell:
        return False
    return bool(cell.get("flag")) if only == "flagged" else cell.get("stated") is False


def _for_agent(column: dict, cell: dict) -> dict[str, Any]:
    out: dict[str, Any] = {
        "column_id": column["column_id"],
        "question": column["title"],
        "answer": cell.get("text") or _PENDING.get(cell.get("state", ""), "No answer yet"),
    }
    for key in ("where", "confidence"):
        if cell.get(key):
            out[key] = cell[key]
    if cell.get("flag"):
        out["flag"] = cell["flag_reason"]
    if cell.get("checked_by_person"):
        out["checked_by_person"] = True
    return out


_PENDING = {
    "queued": "Not read yet",
    "running": "Being read now",
    "failed": "Couldn't be answered",
    "cancelled": "Stopped",
}
