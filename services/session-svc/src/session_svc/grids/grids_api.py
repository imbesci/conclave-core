"""Data rooms and review grids: many files, the same questions of each, one cited answer per cell.

These are the endpoints people use. Any member who can see a grid may change it; only whoever made it may delete it.
Running the questions is in ``grid_runs``, checking answers in ``grid_checks``, and who sees what in ``grid_read``.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from conclave_db import Database
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.files.file_text import text_status
from session_svc.files.uploads import _division_upload_labels, _room_file_min_epoch
from session_svc.grids.agent_tools import build_grid_tools_router
from session_svc.grids.checks import Checked
from session_svc.grids.export import build_grid_export_router, grid_export_save_reason
from session_svc.grids.question_sets_api import build_question_sets_router, set_labels
from session_svc.grids.questions import Question, display_value, parse_answer
from session_svc.grids.reading import (
    MAX_COLUMNS,
    MAX_ROWS,
    VISIBLE_ROWS,
    Reader,
    can_read,
    change_cursor,
    columns_of,
    open_grid,
    progress,
    public_column,
    read_rows,
    reader_in,
)
from session_svc.grids.runs import (
    AGENTS_LOCKED_OUT,
    add_answer,
    agents_can_work,
    feed,
    flag_of,
    plan,
    readable_by_space,
    require_agents,
    stop,
)
from session_svc.live.hub import hub
from session_svc.spaces.membership import _space, act_as, made_for_whom

MAX_GRIDS_LISTED = 60
NEWEST_FIRST = 10


class GridIn(BaseModel):
    created_by: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=160)
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)
    from_set_ids: list[str] = Field(default_factory=list, max_length=10)
    artifact_ids: list[str] = Field(default_factory=list, max_length=MAX_ROWS)


class GridPatch(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=160)


class RowsIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    artifact_ids: list[str] = Field(min_length=1, max_length=MAX_ROWS)


class ColumnsIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)
    from_set_ids: list[str] = Field(default_factory=list, max_length=10)


class ColumnPatch(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    question: Question


class OrderIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    column_ids: list[str] = Field(min_length=1, max_length=MAX_COLUMNS)


class AskAgainIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    row_ids: list[str] | None = Field(default=None, max_length=MAX_ROWS)
    column_ids: list[str] | None = Field(default=None, max_length=MAX_COLUMNS)
    only: Literal["all", "failed", "flagged", "not_stated"] = "all"
    replace_corrections: bool = False


class StopIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    row_ids: list[str] | None = Field(default=None, max_length=MAX_ROWS)


class SourceIn(BaseModel):
    """The words in the file a person took their correction from."""

    quote: str = Field(min_length=1, max_length=1000)
    page: int | None = Field(default=None, ge=1, le=100_000)


class CorrectIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    action: Literal["correct", "confirm", "withdraw"] = "correct"
    stated: bool = True
    value: str | list[str] = Field(default="", max_length=4000)
    reason: str = Field(default="", max_length=500)
    answer_id: str | None = Field(default=None, max_length=120)
    agent_answer_id: str | None = Field(default=None, max_length=120)
    source: SourceIn | None = None


def _no_nul(*values: str) -> None:
    if any("\x00" in v for v in values):
        raise HTTPException(400, "Text can't contain NUL characters.")


def add_columns(
    conn,
    grid: dict,
    space: dict,
    reader: Reader,
    questions: list[Question],
    set_ids: list[str],
    extra_label_ids: list[int] | None = None,
) -> list[str]:
    from session_svc.governance.content_guard import classify_and_check_room_content, extract_text_values

    labels = sorted({*grid["label_ids"], *set_labels(conn, set_ids, reader), *(extra_label_ids or [])})
    if not readable_by_space(conn, space, labels):
        raise HTTPException(
            403,
            "Those questions come from a space whose members aren't all here, so they can't be used in this one.",
        )
    q_texts = [
        t
        for q in questions
        for t in (
            q.title,
            q.question,
            q.guidance,
            *(q.options or []),
            *(extract_text_values(q.flag_rule.model_dump()) if q.flag_rule else ()),
        )
    ]
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=reader.principal_id,
        texts=q_texts,
        existing_label_ids=labels,
        epoch=int(grid["epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=True,
    )
    visible_n = len(columns_of(conn, grid["grid_id"], reader))
    if visible_n + len(questions) > MAX_COLUMNS:
        raise HTTPException(409, f"A grid can have up to {MAX_COLUMNS} questions.")
    top = conn.execute(
        "select coalesce(max(position), 0) as top from grid_column where grid_id = %s", (grid["grid_id"],)
    ).fetchone()["top"]
    ids = []
    for i, q in enumerate(questions, 1):
        ids.append(new_id("gcl"))
        conn.execute(
            """insert into grid_column (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type,
                 unit, options, guidance, flag_rule, created_by)
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                ids[-1], grid["grid_id"], grid["space_id"], grid["epoch"], labels, top + i, q.title, q.question,
                q.answer_type, q.unit, q.options, q.guidance, json.dumps(q.flag_rule.model_dump()) if q.flag_rule else None,
                reader.principal_id,
            ),
        )  # fmt: skip
    return ids


def add_rows(
    conn,
    grid: dict,
    space: dict,
    reader: Reader,
    artifact_ids: list[str],
    extra_label_ids: list[int] | None = None,
) -> tuple[list[str], int, int]:
    """Add files, in the order given. Returns (new_row_ids, files_too_old, already_visible)."""
    wanted = list(dict.fromkeys(artifact_ids))
    found = conn.execute(
        """select a.artifact_id, a.label_ids, a.epoch from unnest(%s::text[]) with ordinality as w (id, i)
           join artifact a on a.artifact_id = w.id
           where a.space_id = %s and a.uploaded_by is not null and a.inline_content is null order by w.i""",
        (wanted, grid["space_id"]),
    ).fetchall()
    files = [f for f in found if can_read(reader, f)]
    if len(files) != len(wanted):
        raise HTTPException(404, "Some of those files aren't available. Refresh the list and try again.")
    floor = _room_file_min_epoch(conn, space)
    usable = [f for f in files if f["epoch"] >= floor]
    visible_rows = conn.execute(
        f"select r.artifact_id {VISIBLE_ROWS}", reader.args(grid["grid_id"])
    ).fetchall()
    visible_arts = {r["artifact_id"] for r in visible_rows}
    already_visible = sum(1 for f in usable if f["artifact_id"] in visible_arts)
    if len(visible_rows) + (len(usable) - already_visible) > MAX_ROWS:
        raise HTTPException(409, f"A grid can have up to {MAX_ROWS:,} files. Start another for the rest.")
    top = conn.execute(
        "select coalesce(max(position), 0) as top from grid_row where grid_id = %s", (grid["grid_id"],)
    ).fetchone()["top"]
    extra = list(extra_label_ids or [])
    if extra:
        rows = []
        for i, f in enumerate(usable, 1):
            merged_lids = sorted({*(f["label_ids"] or []), *extra})
            r = conn.execute(
                """insert into grid_row (row_id, grid_id, space_id, epoch, label_ids, artifact_id, position, added_by)
                   values (%s, %s, %s, %s, %s, %s, %s, %s)
                   on conflict (grid_id, artifact_id) do nothing returning row_id""",
                (
                    new_id("grw"),
                    grid["grid_id"],
                    grid["space_id"],
                    space["current_epoch"],
                    merged_lids,
                    f["artifact_id"],
                    top + i,
                    reader.principal_id,
                ),
            ).fetchone()
            if r:
                rows.append(r)
    else:
        rows = conn.execute(
            """insert into grid_row (row_id, grid_id, space_id, epoch, label_ids, artifact_id, position, added_by)
               select w.row_id, %s, %s, %s, a.label_ids, a.artifact_id, %s + w.i, %s
               from unnest(%s::text[], %s::text[]) with ordinality as w (row_id, artifact_id, i)
               join artifact a using (artifact_id)
               on conflict (grid_id, artifact_id) do nothing returning row_id""",
            (
                grid["grid_id"],
                grid["space_id"],
                space["current_epoch"],
                top,
                reader.principal_id,
                [new_id("grw") for _ in usable],
                [f["artifact_id"] for f in usable],
            ),
        ).fetchall()
    return [r["row_id"] for r in rows], len(files) - len(usable), already_visible


def add_cells(conn, grid: dict, row_ids: list[str], column_ids: list[str]) -> list[dict]:
    return conn.execute(
        """insert into grid_cell (row_id, column_id, grid_id, space_id, epoch, label_ids)
           select r.row_id, c.column_id, r.grid_id, r.space_id, r.epoch, r.label_ids
           from grid_row r cross join grid_column c
           where r.row_id = any(%s) and c.column_id = any(%s) and r.grid_id = %s and c.grid_id = %s
           on conflict do nothing returning row_id, column_id, attempt""",
        (row_ids, column_ids, grid["grid_id"], grid["grid_id"]),
    ).fetchall()


def _changed(conn, grid: dict) -> None:
    conn.execute("update grid set updated_at = now() where grid_id = %s", (grid["grid_id"],))
    hub.publish_space_event(grid["space_id"], "grid", epoch=grid["epoch"], conn=conn)


def _visible_ids(conn, grid_id: str, reader: Reader, row_ids: list[str] | None) -> list[str]:
    """The rows this person can see, out of ``row_ids`` or all of them. Nobody changes a row they can't see."""
    return [
        r["row_id"]
        for r in conn.execute(
            f"select r.row_id {VISIBLE_ROWS} and (%(rows)s::text[] is null or r.row_id = any(%(rows)s))",
            reader.args(grid_id, rows=row_ids),
        ).fetchall()
    ]


def _one_cell(conn, grid_id: str, row_id: str, column_id: str, reader: Reader) -> tuple[dict, dict, dict]:
    row = conn.execute(
        f"select r.*, a.name, a.kind, a.page_count {VISIBLE_ROWS} and r.row_id = %(row)s",
        reader.args(grid_id, row=row_id),
    ).fetchone()
    column = next((c for c in columns_of(conn, grid_id, reader) if c["column_id"] == column_id), None)
    cell = conn.execute(
        "select * from grid_cell where row_id = %s and column_id = %s", (row_id, column_id)
    ).fetchone()
    if not row or not column or not cell:
        raise HTTPException(404, "This answer isn't available any more.")
    return row, column, cell


def grid_room(conn, space_id: str, person: str, label_ids: list[int]) -> tuple[dict, Reader, list[int]]:
    """``(room, what the person may read there, the labels of a new grid)`` where they may make one; 4xx otherwise.
    ``label_ids`` are those of what the grid itself is made from, such as an agent's questions."""
    space = _space(conn, space_id)
    reader = reader_in(conn, space, person)
    if not reader:
        raise HTTPException(404, "unknown space")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "This session is archived. Unarchive it to add a grid.")
    labels = sorted({*_division_upload_labels(conn, space), *label_ids})
    if not set(labels) <= set(reader.labels):
        raise HTTPException(403, "You don't have the access this space's files need.")
    if label_ids and not readable_by_space(conn, space, labels):
        raise HTTPException(
            403, "Not everyone in this room can access everything these questions are based on."
        )
    return space, reader, labels


def make_grid(
    conn,
    space_id: str,
    person: str,
    title: str,
    questions: list[Question],
    *,
    artifact_ids: list[str],
    set_ids: list[str] | None = None,
    label_ids: list[int] | None = None,
) -> dict:
    from session_svc.governance.content_guard import classify_and_check_room_content

    space, reader, labels = grid_room(conn, space_id, person, label_ids or [])
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[title],
        existing_label_ids=labels,
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=True,
    )
    act_as(conn, person)
    grid = conn.execute(
        """insert into grid (grid_id, space_id, epoch, label_ids, title, created_by)
           values (%s, %s, %s, %s, %s, %s) returning *""",
        (new_id("grd"), space_id, space["current_epoch"], labels, title.strip(), person),
    ).fetchone()
    columns = add_columns(conn, grid, space, reader, questions, set_ids or [])
    too_old = 0
    if artifact_ids:
        rows, too_old, _already = add_rows(conn, grid, space, reader, artifact_ids)
        plan(conn, grid["grid_id"], person, add_cells(conn, grid, rows, columns))
        feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return {
        "grid_id": grid["grid_id"],
        "space_id": space_id,
        "title": grid["title"],
        "files_too_old": too_old,
    }


def build_grids_router(db: Database) -> APIRouter:
    router = APIRouter()
    router.include_router(build_question_sets_router(db))
    router.include_router(build_grid_export_router(db))
    router.include_router(build_grid_tools_router(db))

    @router.get("/v1/grids")
    def list_grids(
        viewer: str, space_id: str | None = None, limit: int = MAX_GRIDS_LISTED, _=EdgeOrCoreCaller
    ) -> list[dict]:
        """The grids of one room, also when it is closed; or, without one, of every room still open."""
        limit = max(1, min(limit, MAX_GRIDS_LISTED))
        with db.tx() as conn:
            from session_svc.access.viewer_access import require_active_principal
            from session_svc.governance.compliance import expire_wall_crossings

            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            mine = sorted(viewer_permitted(conn, viewer))
            rows = conn.execute(
                """select g.*, s.name as space_name, s.kind as space_kind, coalesce(p.display_name, g.created_by) as created_by_name,
                          case when s.kind = 'private' then m.joined_epoch else 0 end as floor
                   from grid g join space s using (space_id)
                   join space_member m on m.space_id = g.space_id and m.principal_id = %(me)s
                   left join principal p on p.principal_id = g.created_by
                   where case when %(space)s::text is null then s.archived_at is null else g.space_id = %(space)s end
                     and (s.kind <> 'private' or g.epoch >= m.joined_epoch) and g.label_ids <@ %(labels)s::int[]
                   order by g.updated_at desc limit %(limit)s""",
                {"me": viewer, "space": space_id, "labels": mine, "limit": limit},
            ).fetchall()
            return [
                {
                    **{
                        k: g[k]
                        for k in (
                            "grid_id",
                            "title",
                            "space_id",
                            "space_name",
                            "space_kind",
                            "created_by",
                            "created_by_name",
                            "created_at",
                            "updated_at",
                        )
                    },
                    **progress(conn, g["grid_id"], Reader(g["floor"], mine, viewer)),
                }
                for g in rows
            ]

    @router.post("/v1/spaces/{space_id}/grids", status_code=201)
    def create_grid(space_id: str, body: GridIn, _=EdgeOrCoreCaller) -> dict:
        _no_nul(body.title, *body.artifact_ids)
        with db.tx() as conn:
            return make_grid(
                conn,
                space_id,
                body.created_by,
                body.title,
                body.questions,
                artifact_ids=body.artifact_ids,
                set_ids=body.from_set_ids,
            )

    @router.get("/v1/grids/{grid_id}")
    def get_grid(grid_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, viewer)
            working = agents_can_work(conn, grid, space)
            archived = space.get("archived_at") is not None
            cols = columns_of(conn, grid_id, reader)
            export_save_reason = grid_export_save_reason(conn, grid, space, reader, columns=cols)
            return {
                **{
                    k: grid[k]
                    for k in ("grid_id", "space_id", "title", "created_by", "created_at", "updated_at")
                },
                "space_name": space["name"],
                "space_kind": space["kind"],
                "columns": [public_column(c) for c in cols],
                "progress": progress(conn, grid_id, reader),
                "archived": archived,
                "can_delete": grid["created_by"] == viewer and not archived,
                "can_edit": not archived,
                "can_ask": working and not archived,
                "can_save_export": not export_save_reason,
                "export_save_reason": export_save_reason,
                "notice": "" if working else AGENTS_LOCKED_OUT,
                "agent_made_for": made_for_whom(conn, "grid", [grid_id]).get(grid_id),
                "limits": {"files": MAX_ROWS, "questions": MAX_COLUMNS},
            }

    @router.patch("/v1/grids/{grid_id}")
    def rename_grid(grid_id: str, body: GridPatch, _=EdgeOrCoreCaller) -> dict:
        from session_svc.governance.content_guard import classify_and_check_room_content

        _no_nul(body.title)
        with db.tx() as conn:
            grid, space_row, _reader = open_grid(conn, grid_id, body.actor, lock=True)
            next_labels = classify_and_check_room_content(
                conn,
                space=space_row,
                actor=body.actor,
                texts=[body.title],
                existing_label_ids=grid["label_ids"],
                epoch=int(grid["epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
            )
            conn.execute(
                """update grid set title = %s,
                          label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                       from unnest(grid.label_ids || %s::int[]) as x)
                   where grid_id = %s""",
                (body.title.strip(), next_labels, grid_id),
            )
            _changed(conn, grid)
            return {"grid_id": grid_id, "title": body.title.strip()}

    @router.delete("/v1/grids/{grid_id}")
    def delete_grid(grid_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, _space_row, _reader = open_grid(conn, grid_id, actor, lock=True)
            if grid["created_by"] != actor:
                raise HTTPException(403, "Only the person who made this grid can delete it.")
            stop(conn, db, grid)
            conn.execute("delete from grid where grid_id = %s", (grid_id,))
            hub.publish_space_event(grid["space_id"], "grid", epoch=grid["epoch"], conn=conn)
            return {"deleted": True}

    @router.get("/v1/grids/{grid_id}/rows")
    def get_rows(
        grid_id: str,
        viewer: str,
        offset: int = 0,
        limit: int = 100,
        since: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """A page of rows, or with ``since`` the rows that changed after an earlier answer's ``cursor``."""
        if since is not None and not (since.isdigit() and len(since) < 20):
            raise HTTPException(400, "bad cursor")
        with db.tx() as conn:
            _grid, _space_row, reader = open_grid(conn, grid_id, viewer)
            cursor = change_cursor(conn)
            if since is None:
                rows = read_rows(conn, grid_id, reader, offset=max(0, offset), limit=max(1, min(limit, 200)))
            else:
                rows = read_rows(conn, grid_id, reader, changed_since=since)
            keys = conn.execute(
                f"select md5(coalesce(string_agg(r.row_id, ',' order by r.position, r.row_id), '')) as h {VISIBLE_ROWS}",
                reader.args(grid_id),
            ).fetchone()["h"]
            shape = conn.execute(
                """select md5(coalesce(string_agg(column_id || updated_at::text || position, ',' order by position), '')) as h
                   from grid_column
                   where grid_id = %(grid)s and epoch between %(floor)s and %(ceiling)s and label_ids <@ %(labels)s::int[]""",
                reader.args(grid_id),
            ).fetchone()["h"]
            return {
                "cursor": cursor,
                "rows": rows,
                "progress": progress(conn, grid_id, reader),
                "rows_key": keys,
                "columns_key": shape,
            }

    @router.post("/v1/grids/{grid_id}/rows")
    def add_files(grid_id: str, body: RowsIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
            require_agents(conn, grid, space)
            rows, too_old, already = add_rows(conn, grid, space, reader, body.artifact_ids)
            columns = columns_of(conn, grid_id, reader)
            plan(conn, grid_id, body.actor, add_cells(conn, grid, rows, [c["column_id"] for c in columns]))
            feed(conn, grid_id)
            _changed(conn, grid)
            return {"added": len(rows), "already_there": already, "files_too_old": too_old}

    @router.delete("/v1/grids/{grid_id}/rows/{row_id}")
    def remove_file(grid_id: str, row_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        """Take a file out of the grid, with its answers. The file itself stays in the room."""
        with db.tx() as conn:
            grid, _space_row, reader = open_grid(conn, grid_id, actor, lock=True)
            if not _visible_ids(conn, grid_id, reader, [row_id]):
                raise HTTPException(404, "This file isn't in the grid any more.")
            stop(conn, db, grid, [row_id])
            conn.execute("delete from grid_row where row_id = %s", (row_id,))
            feed(conn, grid_id)
            _changed(conn, grid)
            return {"removed": True}

    @router.post("/v1/grids/{grid_id}/columns")
    def add_questions(grid_id: str, body: ColumnsIn, _=EdgeOrCoreCaller) -> dict:
        """Add questions and ask only those, of every file this person can see."""
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
            require_agents(conn, grid, space)
            columns = add_columns(conn, grid, space, reader, body.questions, body.from_set_ids)
            rows = _visible_ids(conn, grid_id, reader, None)
            plan(conn, grid_id, body.actor, add_cells(conn, grid, rows, columns))
            feed(conn, grid_id)
            _changed(conn, grid)
            return {"column_ids": columns}

    def _column(conn, grid_id: str, column_id: str, reader: Reader) -> dict:
        found = next((c for c in columns_of(conn, grid_id, reader) if c["column_id"] == column_id), None)
        if not found:
            raise HTTPException(404, "This question isn't in the grid any more.")
        return found

    @router.patch("/v1/grids/{grid_id}/columns/{column_id}")
    def edit_question(grid_id: str, column_id: str, body: ColumnPatch, _=EdgeOrCoreCaller) -> dict:
        """Change a question. Flags are worked out again at once; answers stay until someone asks it again."""
        from session_svc.governance.content_guard import classify_and_check_room_content, extract_text_values

        q = body.question
        with db.tx() as conn:
            grid, space_row, reader = open_grid(conn, grid_id, body.actor, lock=True)
            old = _column(conn, grid_id, column_id, reader)
            if (q.answer_type, q.unit) != (old["answer_type"], old["unit"]):
                raise HTTPException(
                    409, "The kind of answer and its unit can't be changed. Add a new question instead."
                )
            col_labels = classify_and_check_room_content(
                conn,
                space=space_row,
                actor=body.actor,
                texts=[
                    q.title,
                    q.question,
                    q.guidance,
                    *(q.options or []),
                    *(extract_text_values(q.flag_rule.model_dump()) if q.flag_rule else ()),
                ],
                existing_label_ids=old["label_ids"],
                epoch=int(old["epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
            )
            column = conn.execute(
                """update grid_column set title = %s, question = %s, options = %s, guidance = %s, flag_rule = %s,
                          label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                       from unnest(grid_column.label_ids || %s::int[]) as x),
                          updated_by = %s, updated_at = now() where column_id = %s returning *""",
                (
                    q.title,
                    q.question,
                    q.options,
                    q.guidance,
                    json.dumps(q.flag_rule.model_dump()) if q.flag_rule else None,
                    col_labels,
                    body.actor,
                    column_id,
                ),
            ).fetchone()
            visible_rows = _visible_ids(conn, grid_id, reader, None)
            for c in conn.execute(
                """select e.row_id, n.stated, n.value, n.kind, n.agent_flag, n.check_flag, e.flag, e.flag_reason
                   from grid_cell e join grid_answer n on n.answer_id = coalesce(e.correction_id, e.answer_id)
                   where e.column_id = %(col)s and e.row_id = any(%(rows)s)
                     and n.epoch between %(floor)s and %(ceiling)s and n.label_ids <@ %(labels)s::int[]""",
                reader.args(grid_id, col=column_id, rows=visible_rows),
            ).fetchall():
                flag, reason = _flag_now(column, c)
                if (flag, reason) != (c["flag"], c["flag_reason"]):
                    conn.execute(
                        "update grid_cell set flag = %s, flag_reason = %s where row_id = %s and column_id = %s",
                        (flag, reason, c["row_id"], column_id),
                    )
            asked_differently = any(column[k] != old[k] for k in ("question", "options", "guidance"))
            if asked_differently:
                running = conn.execute(
                    """update grid_cell set attempt = attempt + 1, state = 'queued'
                       where column_id = %s and state in ('queued', 'running') returning row_id, column_id, attempt""",
                    (column_id,),
                ).fetchall()
                plan(conn, grid_id, body.actor, running)
                feed(conn, grid_id)
            _changed(conn, grid)
            return {"column": public_column(column), "should_ask_again": asked_differently}

    @router.delete("/v1/grids/{grid_id}/columns/{column_id}")
    def remove_question(grid_id: str, column_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, _space_row, reader = open_grid(conn, grid_id, actor, lock=True)
            _column(conn, grid_id, column_id, reader)
            conn.execute("delete from grid_column where column_id = %s", (column_id,))
            _changed(conn, grid)
            return {"removed": True}

    @router.post("/v1/grids/{grid_id}/columns/order")
    def order_questions(grid_id: str, body: OrderIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, _space_row, reader = open_grid(conn, grid_id, body.actor, lock=True)
            have = [c["column_id"] for c in columns_of(conn, grid_id, reader)]
            if sorted(have) != sorted(body.column_ids):
                raise HTTPException(409, "The questions changed while you were moving them. Try again.")
            conn.execute(
                """update grid_column c set position = w.i, updated_at = now()
                   from unnest(%s::text[]) with ordinality as w (column_id, i) where c.column_id = w.column_id""",
                (body.column_ids,),
            )
            _changed(conn, grid)
            return {"ok": True}

    @router.post("/v1/grids/{grid_id}/ask-again")
    def ask_again(grid_id: str, body: AskAgainIn, _=EdgeOrCoreCaller) -> dict:
        """Ask some cells again. Cells a person corrected are left alone, and counted, unless they said to replace them."""
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
            require_agents(conn, grid, space)
            visible_cols = [c["column_id"] for c in columns_of(conn, grid_id, reader)]
            visible_col_set = set(visible_cols)
            cols = (
                visible_cols
                if body.column_ids is None
                else [c for c in body.column_ids if c in visible_col_set]
            )
            args = reader.args(
                grid_id,
                rows=_visible_ids(conn, grid_id, reader, body.row_ids),
                columns=cols,
                only=body.only,
                replace=body.replace_corrections,
            )
            chosen = """
                e.grid_id = %(grid)s and e.row_id = any(%(rows)s)
                and e.column_id = any(%(columns)s)
                and e.state not in ('queued', 'running')
                and case %(only)s
                      when 'failed' then e.state in ('failed', 'cancelled') or e.error <> ''
                      when 'flagged' then e.flag <> ''
                      when 'not_stated' then exists (
                        select 1 from grid_answer n
                        where n.answer_id = coalesce(e.correction_id, e.answer_id) and not n.stated
                          and n.epoch between %(floor)s and %(ceiling)s and n.label_ids <@ %(labels)s::int[])
                      else true end
            """
            kept = conn.execute(
                f"select count(*)::int as n from grid_cell e where {chosen} and e.correction_id is not null and not %(replace)s",
                args,
            ).fetchone()["n"]
            cells = conn.execute(
                f"""update grid_cell e set state = 'queued', attempt = attempt + 1, error = '',
                           replace_correction = e.correction_id is not null
                    where {chosen} and (e.correction_id is null or %(replace)s)
                    returning e.row_id, e.column_id, e.attempt""",
                args,
            ).fetchall()
            few = len({c["row_id"] for c in cells}) <= NEWEST_FIRST
            plan(conn, grid_id, body.actor, cells, priority=1 if few else 0)
            feed(conn, grid_id)
            _changed(conn, grid)
            return {"asked": len(cells), "corrected_kept": kept}

    @router.post("/v1/grids/{grid_id}/stop")
    def stop_work(grid_id: str, body: StopIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            grid, _space_row, reader = open_grid(conn, grid_id, body.actor, lock=True)
            rows = _visible_ids(conn, grid_id, reader, body.row_ids)
            cols = [c["column_id"] for c in columns_of(conn, grid_id, reader)]
            stopped = stop(conn, db, grid, rows, cols)
            feed(conn, grid_id)
            _changed(conn, grid)
            return {"stopped": stopped}

    @router.get("/v1/grids/{grid_id}/cells/{row_id}/{column_id}")
    def get_cell(grid_id: str, row_id: str, column_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Everything about one answer: its sources, why it is or isn't trusted, and who changed it when."""
        with db.tx() as conn:
            _grid, _space_row, reader = open_grid(conn, grid_id, viewer)
            row, column, cell = _one_cell(conn, grid_id, row_id, column_id, reader)
            history = [
                h
                for h in conn.execute(
                    """select n.*, coalesce(p.display_name, n.created_by) as created_by_name
                       from grid_answer n left join principal p on p.principal_id = n.created_by
                       where n.row_id = %s and n.column_id = %s order by n.created_at desc, n.answer_id limit 50""",
                    (row_id, column_id),
                ).fetchall()
                if can_read(reader, h)
            ]
            keep = ("answer_id", "attempt", "kind", "question", "stated", "value", "display", "confidence", "reasons",
                    "evidence", "agent_flag", "check_flag", "created_by", "created_by_name", "reason", "created_at")  # fmt: skip
            shown = {h["answer_id"]: {k: h[k] for k in keep} for h in history}
            return {
                "row": {k: row[k] for k in ("row_id", "artifact_id", "name", "kind", "page_count")},
                "file": text_status(conn, row["artifact_id"]),
                "column": public_column(column),
                "state": cell["state"],
                "error": cell["error"],
                "flag": cell["flag"],
                "flag_reason": cell["flag_reason"],
                "answer": shown.get(cell["correction_id"] or cell["answer_id"]),
                "agent_answer": shown.get(cell["answer_id"]),
                "history": list(shown.values()),
            }

    @router.post("/v1/grids/{grid_id}/cells/{row_id}/{column_id}")
    def change_cell(grid_id: str, row_id: str, column_id: str, body: CorrectIn, _=EdgeOrCoreCaller) -> dict:
        """Correct an answer, confirm the agent's, or go back to the agent's. Each is recorded; nothing is overwritten."""
        _no_nul(
            body.reason,
            body.source.quote if body.source else "",
            *([body.value] if isinstance(body.value, str) else body.value),
        )
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
            row, column, cell = _one_cell(conn, grid_id, row_id, column_id, reader)
            theirs = conn.execute(
                "select * from grid_answer where answer_id = %s", (cell["answer_id"],)
            ).fetchone()
            seen = [
                (body.answer_id, cell["correction_id"] or cell["answer_id"]),
                (body.agent_answer_id, cell["answer_id"]),
            ]
            if any(shown and shown != now for shown, now in seen):
                raise HTTPException(409, "This answer changed while you were looking at it. Check it again.")
            if body.action != "correct" and not theirs:
                raise HTTPException(409, "There is no answer from an agent here yet.")
            if body.action == "withdraw" and not cell["correction_id"]:
                raise HTTPException(409, "This is already the agent's answer.")
            if body.action == "correct":
                try:
                    kind, unit = column["answer_type"], column["unit"]
                    value = parse_answer(body.value, kind, unit, column["options"]) if body.stated else None
                except ValueError as exc:
                    raise HTTPException(422, f"To correct this answer, {exc}.") from exc
                said = Checked(body.stated, value, display_value(value, kind, unit))
                if body.source and body.stated and body.source.quote.strip():
                    file_id = row["artifact_id"]
                    said.evidence = [
                        {
                            "server": "room_files",
                            "object_ref": file_id,
                            "artifact_id": file_id,
                            "page": body.source.page,
                            "quote": body.source.quote.strip(),
                        }
                    ]
            else:
                said = Checked(
                    theirs["stated"],
                    theirs["value"],
                    theirs["display"],
                    evidence=theirs["evidence"],
                    agent_flag=theirs["agent_flag"],
                    check_flag=theirs["check_flag"],
                )
            from session_svc.governance.content_guard import classify_and_check_room_content

            record = {"correct": "correction", "confirm": "confirmation", "withdraw": "withdrawal"}[
                body.action
            ]
            cell_texts = [
                body.reason,
                body.source.quote if body.source else "",
                *([body.value] if isinstance(body.value, str) else list(body.value)),
            ]
            ans_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.actor,
                texts=cell_texts,
                existing_label_ids=sorted({*row["label_ids"], *column["label_ids"], *grid["label_ids"]}),
                epoch=int(space["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )
            answer_id = add_answer(
                conn,
                row=row,
                column=column,
                attempt=cell["attempt"],
                kind=record,
                checked=said,
                by=body.actor,
                label_ids=ans_labels,
                epoch=space["current_epoch"],
                reason=body.reason.strip(),
            )
            flag, why = _flag_now(
                column, {"kind": "agent" if body.action == "withdraw" else record, **vars(said)}
            )
            conn.execute(
                """update grid_cell set correction_id = %s, flag = %s, flag_reason = %s, error = '',
                          state = case when state in ('queued', 'running') then state else 'answered' end,
                          replace_correction = false
                   where row_id = %s and column_id = %s""",
                (None if body.action == "withdraw" else answer_id, flag, why, row_id, column_id),
            )
            _changed(conn, grid)
            return {"rows": read_rows(conn, grid_id, reader, row_ids=[row_id])}

    return router


def _flag_now(column: dict, answer: dict[str, Any]) -> tuple[str, str]:
    """A person's correction is still held to the column's rule. One they confirmed has been looked at, so it isn't."""
    if answer["kind"] == "confirmation":
        return "", ""
    theirs = answer["kind"] == "agent"
    return flag_of(
        column,
        stated=answer["stated"],
        value=answer["value"],
        agent_flag=answer["agent_flag"] if theirs else "",
        check_flag=answer["check_flag"] if theirs else "",
    )
