"""Running a review grid: one agent run per file and batch of questions, started a few at a time.

Asking for answers only queues ``grid_run`` rows. ``feed`` turns them into launches once the file's text has been read,
keeping a few ahead of what may run at once, so a grid of 500 files holds 8 launches rather than 2,000. Every cell has
an attempt number and a run remembers which attempt it is answering: a late, repeated or superseded result is dropped.

Locks: whatever changes a grid's cells first locks its ``grid`` row. Tasks are only cancelled after that commits,
because a finishing task already holds its own row when it asks for the grid's.
"""

from __future__ import annotations

import logging

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.grids.runs.lifecycle import FILE_LOCKED_OUT, _end_run
from session_svc.grids.runs.prompting import _open_columns, _prompt, _schema
from session_svc.tasks.launches.queueing import enqueue_run

log = logging.getLogger("conclave.grids")


PURPOSE = "grid.row"


ROLE = "extractor"


TOOLS = ["room_files.search", "room_files.read"]


QUESTIONS_PER_RUN = 12


RUNS_AT_ONCE = 6


RUNS_AHEAD = RUNS_AT_ONCE + 2


RESTARTS = 1


NOTIFY_FROM = 5


STUCK_SECONDS = 180


AGENTS_LOCKED_OUT = (
    "Someone joined this room after this grid was made, so agents can't work on it any more. "
    "Start a new grid to carry on."
)


def agents_can_work(conn, grid: dict, space: dict) -> bool:
    return grid["epoch"] >= _room_file_min_epoch(conn, space)


def require_agents(conn, grid: dict, space: dict) -> None:
    if not agents_can_work(conn, grid, space):
        raise HTTPException(409, AGENTS_LOCKED_OUT)


def plan(conn, grid_id: str, asked_by: str, cells: list[dict], *, priority: int = 0) -> int:
    """Queue runs for these queued cells (``row_id``, ``column_id``, ``attempt``). Returns how many."""
    order = {
        r["column_id"]: r["position"]
        for r in conn.execute(
            "select column_id, position from grid_column where grid_id = %s", (grid_id,)
        ).fetchall()
    }
    by_row: dict[str, list[dict]] = {}
    for c in cells:
        by_row.setdefault(c["row_id"], []).append(c)
    batch_id, runs = new_id("gba"), []
    space_id = conn.execute("select space_id from grid where grid_id = %s", (grid_id,)).fetchone()["space_id"]
    for row_id, mine in by_row.items():
        mine.sort(key=lambda c: order.get(c["column_id"], 0))
        for i in range(0, len(mine), QUESTIONS_PER_RUN):
            part = mine[i : i + QUESTIONS_PER_RUN]
            runs.append(
                (
                    new_id("grn"),
                    batch_id,
                    grid_id,
                    row_id,
                    space_id,
                    asked_by,
                    [c["column_id"] for c in part],
                    [c["attempt"] for c in part],
                    priority,
                )
            )
    if runs:
        with conn.cursor() as cur:
            cur.executemany(
                """insert into grid_run (run_id, batch_id, grid_id, row_id, space_id, requested_by, column_ids, attempts, priority)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                runs,
            )
    return len(runs)


def feed(conn, grid_id: str) -> None:
    """Start as many waiting runs as there is room for. The caller holds the grid's lock."""
    grid = conn.execute("select * from grid where grid_id = %s", (grid_id,)).fetchone()
    space = conn.execute("select * from space where space_id = %s", (grid["space_id"],)).fetchone()
    for run in conn.execute(
        """select g.*, f.state as text_state, f.error as text_error
           from grid_run g join grid_row r using (row_id) join file_text f on f.artifact_id = r.artifact_id
           where g.grid_id = %s and g.state = 'waiting' and f.state in ('no_text', 'failed') limit 400""",
        (grid_id,),
    ).fetchall():
        why = (
            "No words could be read in this file. It may be a photo, a drawing or a very faint scan."
            if run["text_state"] == "no_text"
            else f"This file couldn't be read. {run['text_error']}".strip()
        )
        _end_run(conn, run, "failed", why)
    if not agents_can_work(conn, grid, space):
        for run in conn.execute(
            "select * from grid_run where grid_id = %s and state = 'waiting'", (grid_id,)
        ).fetchall():
            _end_run(conn, run, "failed", AGENTS_LOCKED_OUT)
        return
    running = conn.execute(
        "select count(*)::int as n from grid_run where grid_id = %s and state = 'started'", (grid_id,)
    ).fetchone()["n"]
    floor = _room_file_min_epoch(conn, space)
    while running < RUNS_AHEAD:
        run = conn.execute(
            """select g.*, a.name, a.kind, a.page_count, a.epoch as file_epoch, a.artifact_id,
                      coalesce(f.notice, '') as notice
               from grid_run g join grid_row r using (row_id) join artifact a on a.artifact_id = r.artifact_id
               left join file_text f on f.artifact_id = a.artifact_id
               where g.grid_id = %s and g.state = 'waiting' and coalesce(f.state, 'ready') = 'ready'
               order by g.priority desc, g.created_at, r.position, g.run_id limit 1 for update of g skip locked""",
            (grid_id,),
        ).fetchone()
        if not run:
            return
        if run["file_epoch"] < floor:
            _end_run(conn, run, "failed", FILE_LOCKED_OUT)
            continue
        columns = _open_columns(conn, run)
        if not columns:
            conn.execute(
                "update grid_run set state = 'done', finished_at = now() where run_id = %s", (run["run_id"],)
            )
            continue
        launch_id = enqueue_run(
            conn,
            space_id=run["space_id"],
            requested_by=run["requested_by"],
            role=ROLE,
            prompt=_prompt(run, columns),
            purpose=PURPOSE,
            purpose_ref=run["run_id"],
            result_schema=_schema(len(columns)),
            group_key=f"grid:{grid_id}",
            group_limit=RUNS_AT_ONCE,
            allowed_tools=TOOLS,
            source_artifact_ids=[run["artifact_id"]],
        )
        conn.execute(
            """update grid_run set state = 'started', launch_id = %s, column_ids = %s, attempts = %s where run_id = %s""",
            (launch_id, [c["column_id"] for c in columns], [c["attempt"] for c in columns], run["run_id"]),
        )
        conn.execute(
            "update grid_cell set state = 'running' where row_id = %s and column_id = any(%s) and state = 'queued'",
            (run["row_id"], [c["column_id"] for c in columns]),
        )
        running += 1
