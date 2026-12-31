from __future__ import annotations

import json

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.grids.contents import _changed, _flag_now, _visible_ids, add_cells, add_columns, add_rows
from session_svc.grids.reading import Reader, columns_of, open_grid, public_column
from session_svc.grids.runs.ending import stop
from session_svc.grids.runs.planning import feed, plan, require_agents
from session_svc.grids.schemas import (
    NEWEST_FIRST,
    AskAgainIn,
    ColumnPatch,
    ColumnsIn,
    OrderIn,
    RowsIn,
    StopIn,
)


def _column(conn, grid_id: str, column_id: str, reader: Reader) -> dict:
    found = next((c for c in columns_of(conn, grid_id, reader) if c["column_id"] == column_id), None)
    if not found:
        raise HTTPException(404, "This question isn't in the grid any more.")
    return found


def _add_files(grid_id: str, body: RowsIn, db: Database) -> dict:
    with db.tx() as conn:
        grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
        require_agents(conn, grid, space)
        rows, too_old, already = add_rows(conn, grid, space, reader, body.artifact_ids)
        columns = columns_of(conn, grid_id, reader)
        plan(conn, grid_id, body.actor, add_cells(conn, grid, rows, [c["column_id"] for c in columns]))
        feed(conn, grid_id)
        _changed(conn, grid)
        return {"added": len(rows), "already_there": already, "files_too_old": too_old}


def _remove_file(grid_id: str, row_id: str, actor: str, db: Database) -> dict:
    with db.tx() as conn:
        grid, _space_row, reader = open_grid(conn, grid_id, actor, lock=True)
        if not _visible_ids(conn, grid_id, reader, [row_id]):
            raise HTTPException(404, "This file isn't in the grid any more.")
        stop(conn, db, grid, [row_id])
        conn.execute("delete from grid_row where row_id = %s", (row_id,))
        feed(conn, grid_id)
        _changed(conn, grid)
        return {"removed": True}


def _add_questions(grid_id: str, body: ColumnsIn, db: Database) -> dict:
    with db.tx() as conn:
        grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
        require_agents(conn, grid, space)
        columns = add_columns(conn, grid, space, reader, body.questions, body.from_set_ids)
        rows = _visible_ids(conn, grid_id, reader, None)
        plan(conn, grid_id, body.actor, add_cells(conn, grid, rows, columns))
        feed(conn, grid_id)
        _changed(conn, grid)
        return {"column_ids": columns}


def _edit_question(grid_id: str, column_id: str, body: ColumnPatch, db: Database) -> dict:
    from session_svc.governance.content_guard.checking import classify_and_check_room_content
    from session_svc.governance.content_guard.normalizing import extract_text_values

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


def _order_questions(grid_id: str, body: OrderIn, db: Database) -> dict:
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


def _ask_again(grid_id: str, body: AskAgainIn, db: Database) -> dict:
    with db.tx() as conn:
        grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
        require_agents(conn, grid, space)
        visible_cols = [c["column_id"] for c in columns_of(conn, grid_id, reader)]
        visible_col_set = set(visible_cols)
        cols = (
            visible_cols if body.column_ids is None else [c for c in body.column_ids if c in visible_col_set]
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


def _stop_work(grid_id: str, body: StopIn, db: Database) -> dict:
    with db.tx() as conn:
        grid, _space_row, reader = open_grid(conn, grid_id, body.actor, lock=True)
        rows = _visible_ids(conn, grid_id, reader, body.row_ids)
        cols = [c["column_id"] for c in columns_of(conn, grid_id, reader)]
        stopped = stop(conn, db, grid, rows, cols)
        feed(conn, grid_id)
        _changed(conn, grid)
        return {"stopped": stopped}


def add_editing_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/grids/{grid_id}/rows")
    def add_files(grid_id: str, body: RowsIn, _=EdgeOrCoreCaller) -> dict:
        return _add_files(grid_id, body, db)

    @router.delete("/v1/grids/{grid_id}/rows/{row_id}")
    def remove_file(grid_id: str, row_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        """Take a file out of the grid, with its answers. The file itself stays in the room."""
        return _remove_file(grid_id, row_id, actor, db)

    @router.post("/v1/grids/{grid_id}/columns")
    def add_questions(grid_id: str, body: ColumnsIn, _=EdgeOrCoreCaller) -> dict:
        """Add questions and ask only those, of every file this person can see."""
        return _add_questions(grid_id, body, db)

    @router.patch("/v1/grids/{grid_id}/columns/{column_id}")
    def edit_question(grid_id: str, column_id: str, body: ColumnPatch, _=EdgeOrCoreCaller) -> dict:
        """Change a question. Flags are worked out again at once; answers stay until someone asks it again."""
        return _edit_question(grid_id, column_id, body, db)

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
        return _order_questions(grid_id, body, db)

    @router.post("/v1/grids/{grid_id}/ask-again")
    def ask_again(grid_id: str, body: AskAgainIn, _=EdgeOrCoreCaller) -> dict:
        """Ask some cells again. Cells a person corrected are left alone, and counted, unless they said to replace them."""
        return _ask_again(grid_id, body, db)

    @router.post("/v1/grids/{grid_id}/stop")
    def stop_work(grid_id: str, body: StopIn, _=EdgeOrCoreCaller) -> dict:
        return _stop_work(grid_id, body, db)
