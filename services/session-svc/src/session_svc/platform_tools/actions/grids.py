from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from session_svc.grids.contents import _changed, _visible_ids, add_cells, add_columns, add_rows
from session_svc.grids.questions.rules import Question
from session_svc.grids.reading import MAX_COLUMNS, MAX_ROWS, columns_of, open_grid
from session_svc.grids.runs.ending import stop as stop_grid_runs
from session_svc.grids.runs.planning import feed, require_agents
from session_svc.grids.runs.planning import plan as plan_grid_runs
from session_svc.grids.schemas import NEWEST_FIRST
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.actions.database import _current_database
from session_svc.platform_tools.making.audience import _in_room
from session_svc.platform_tools.making.inputs import GridQuestion, Input
from session_svc.platform_tools.making.proposals import Ask, Proposal


class GridAddColumnsIn(Input):
    grid_id: ShortStr
    questions: list[GridQuestion] = Field(min_length=1, max_length=MAX_COLUMNS)


def _grid_add_cols_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {"grid_id": grid["grid_id"], "space_id": space["space_id"]}


def _grid_add_cols_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    require_agents(conn, grid, space)
    _room, seen_by = _in_room(conn, ask, plan, ask.labels)
    titles = ", ".join(q.title for q in ask.args.questions[:6])
    return Proposal(
        [
            ("Grid", grid["title"]),
            ("Room", space["name"]),
            ("Questions", titles),
            ("Who can see it", seen_by),
        ],
        f"Add {len(ask.args.questions)} question column(s) to review grid '{grid['title']}' and start answering.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_add_cols_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    require_agents(conn, grid, space)
    _in_room(conn, ask, plan, ask.labels)
    qs = [Question(**q.model_dump()) for q in ask.args.questions]
    col_ids = add_columns(conn, grid, space, reader, qs, [], extra_label_ids=list(ask.labels))
    rows = _visible_ids(conn, grid["grid_id"], reader, None)
    plan_cells = add_cells(conn, grid, rows, col_ids)
    plan_grid_runs(conn, grid["grid_id"], person, plan_cells)
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return (
        "grid",
        grid["grid_id"],
        {"grid_id": grid["grid_id"], "column_ids": col_ids, "queued_cells": len(plan_cells)},
    )


class GridAddFilesIn(Input):
    grid_id: ShortStr
    artifact_ids: list[ShortStr] = Field(min_length=1, max_length=MAX_ROWS)


def _grid_add_files_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {
        "grid_id": grid["grid_id"],
        "space_id": space["space_id"],
        "artifact_ids": list(dict.fromkeys(ask.args.artifact_ids)),
    }


def _grid_add_files_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    require_agents(conn, grid, space)
    _room, seen_by = _in_room(conn, ask, plan, ask.labels)
    return Proposal(
        [
            ("Grid", grid["title"]),
            ("Room", space["name"]),
            ("Files", f"{len(plan['artifact_ids'])} file(s)"),
            ("Who can see it", seen_by),
        ],
        f"Add {len(plan['artifact_ids'])} file(s) to review grid '{grid['title']}' and start answering.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_add_files_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    require_agents(conn, grid, space)
    _in_room(conn, ask, plan, ask.labels)
    rows, too_old, already = add_rows(
        conn, grid, space, reader, plan["artifact_ids"], extra_label_ids=list(ask.labels)
    )
    cols = columns_of(conn, grid["grid_id"], reader)
    cells = add_cells(conn, grid, rows, [c["column_id"] for c in cols])
    plan_grid_runs(conn, grid["grid_id"], person, cells)
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return (
        "grid",
        grid["grid_id"],
        {"grid_id": grid["grid_id"], "added": len(rows), "already_there": already, "files_too_old": too_old},
    )


class GridRerunIn(Input):
    grid_id: ShortStr
    only: Literal["all", "failed", "flagged", "not_stated"] = "failed"
    row_ids: list[ShortStr] | None = Field(default=None, max_length=MAX_ROWS)
    column_ids: list[ShortStr] | None = Field(default=None, max_length=MAX_COLUMNS)
    replace_corrections: bool = False


def _grid_rerun_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {"grid_id": grid["grid_id"], "space_id": space["space_id"]}


def _grid_rerun_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    require_agents(conn, grid, space)
    return Proposal(
        [("Grid", grid["title"]), ("Room", space["name"]), ("Scope", ask.args.only)],
        f"Re-run {ask.args.only} cells in review grid '{grid['title']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_rerun_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    require_agents(conn, grid, space)
    visible_cols = [c["column_id"] for c in columns_of(conn, grid["grid_id"], reader)]
    visible_col_set = set(visible_cols)
    cols = (
        visible_cols
        if ask.args.column_ids is None
        else [c for c in ask.args.column_ids if c in visible_col_set]
    )
    args = reader.args(
        grid["grid_id"],
        rows=_visible_ids(conn, grid["grid_id"], reader, ask.args.row_ids),
        columns=cols,
        only=ask.args.only,
        replace=ask.args.replace_corrections,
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
    plan_grid_runs(conn, grid["grid_id"], person, cells, priority=1 if few else 0)
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return "grid", grid["grid_id"], {"grid_id": grid["grid_id"], "asked": len(cells), "corrected_kept": kept}


class GridStopIn(Input):
    grid_id: ShortStr
    row_ids: list[ShortStr] | None = Field(default=None, max_length=MAX_ROWS)


def _grid_stop_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {"grid_id": grid["grid_id"], "space_id": space["space_id"]}


def _grid_stop_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    return Proposal(
        [("Grid", grid["title"]), ("Room", space["name"]), ("Action", "Stop queued and running cells")],
        f"Stop active extraction work on review grid '{grid['title']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_stop_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, _space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    rows = _visible_ids(conn, grid["grid_id"], reader, ask.args.row_ids)
    cols = [c["column_id"] for c in columns_of(conn, grid["grid_id"], reader)]
    db = _current_database()
    if db is not None:
        stopped = stop_grid_runs(conn, db, grid, rows, cols)
    else:
        conn.execute(
            """update grid_run set state = 'cancelled', finished_at = now()
               where grid_id = %s and state in ('waiting', 'started') and row_id = any(%s)""",
            (grid["grid_id"], rows),
        )
        stopped = conn.execute(
            """update grid_cell set replace_correction = false,
                      state = case when answer_id is null and correction_id is null then 'cancelled' else 'answered' end
               where grid_id = %s and state in ('queued', 'running') and row_id = any(%s) and column_id = any(%s)""",
            (grid["grid_id"], rows, cols),
        ).rowcount
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return "grid", grid["grid_id"], {"grid_id": grid["grid_id"], "stopped": stopped}
