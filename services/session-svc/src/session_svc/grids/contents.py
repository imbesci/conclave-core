from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.grids.question_sets_router import set_labels
from session_svc.grids.questions.rules import Question
from session_svc.grids.reading import (
    MAX_COLUMNS,
    MAX_ROWS,
    VISIBLE_ROWS,
    Reader,
    can_read,
    columns_of,
    reader_in,
)
from session_svc.grids.runs.ending import readable_by_space
from session_svc.grids.runs.planning import feed, plan
from session_svc.grids.runs.results import flag_of
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _space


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
    from session_svc.governance.content_guard.checking import classify_and_check_room_content
    from session_svc.governance.content_guard.normalizing import extract_text_values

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
    from session_svc.governance.content_guard.checking import classify_and_check_room_content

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
