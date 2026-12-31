"""Who may see which part of a review grid, and reading it a page at a time.

A grid needs membership, its epoch and its labels. Each row also needs its file to be readable right now and every label
in ``grid_row.label_ids``, which gathers the labels of all the answers in the row. A row someone may not see is left out of
everything they are shown, including counts, so nothing hints that it exists. Agents go through the same checks with
their task's epoch and labels.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

MAX_ROWS = 1_000
MAX_COLUMNS = 40
CELL_TEXT = 400
SECONDS_AFTER_READING = 60


@dataclass(frozen=True)
class Reader:
    """Someone reading: the epochs and labels they may see. ``principal_id`` is empty for an agent's task."""

    floor: int
    labels: list[int]
    principal_id: str = ""
    ceiling: int = 2**31 - 1

    def args(self, grid_id: str, **more: Any) -> dict[str, Any]:
        return {
            "grid": grid_id,
            "floor": self.floor,
            "ceiling": self.ceiling,
            "labels": self.labels,
            "viewer": self.principal_id,
            **more,
        }


VISIBLE_ROWS = """
    from grid_row r join artifact a on a.artifact_id = r.artifact_id
    where r.grid_id = %(grid)s and r.epoch between %(floor)s and %(ceiling)s and a.epoch between %(floor)s and %(ceiling)s
      and a.deleted_at is null
      and (a.classification_state = 'ready' or (%(viewer)s <> '' and a.uploaded_by = %(viewer)s))
      and r.label_ids <@ %(labels)s::int[] and a.label_ids <@ %(labels)s::int[]
"""


def reader_in(conn, space: dict, principal_id: str) -> Reader | None:
    """What ``principal_id`` may read in ``space``; ``None`` if they aren't a member."""
    from session_svc.access.viewer_access.rooms import room_scope

    try:
        _space, floor, mine = room_scope(conn, space["space_id"], principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            return None
        raise
    return Reader(floor, sorted(mine), principal_id)


def can_read(reader: Reader, thing: dict) -> bool:
    return reader.floor <= thing["epoch"] <= reader.ceiling and label_set_readable(
        thing["label_ids"], set(reader.labels)
    )


def open_grid(conn, grid_id: str, viewer: str, *, lock: bool = False) -> tuple[dict, dict, Reader]:
    """``(grid, space, reader)`` if ``viewer`` may see the grid now; otherwise 404, whatever the reason."""
    grid = conn.execute(
        "select * from grid where grid_id = %s" + (" for update" if lock else ""), (grid_id,)
    ).fetchone()
    space = (
        grid
        and conn.execute(
            "select * from space where space_id = %s" + (" for key share" if lock else ""),
            (grid["space_id"],),
        ).fetchone()
    )
    reader = reader_in(conn, space, viewer) if space else None
    if not reader or not can_read(reader, grid):
        raise HTTPException(
            404, "This grid isn't available. It may have been deleted, or you may no longer have access."
        )
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "data_rooms", viewer, space_id=space["space_id"]):
        raise HTTPException(403, "Data rooms are disabled by feature flag policy.")
    if lock:
        if space.get("archived_at") is not None:
            raise HTTPException(409, "This session is archived. Unarchive it to make changes.")
        conn.execute("select set_config('conclave.actor', %s, true)", (viewer,))
    return grid, space, reader


def columns_of(conn, grid_id: str, reader: Reader) -> list[dict]:
    rows = conn.execute(
        "select * from grid_column where grid_id = %s order by position, created_at", (grid_id,)
    ).fetchall()
    return [c for c in rows if can_read(reader, c)]


def public_column(c: dict) -> dict:
    keys = ("column_id", "title", "question", "answer_type", "unit", "options", "guidance", "flag_rule")
    return {k: c[k] for k in keys}


def progress(conn, grid_id: str, reader: Reader) -> dict[str, int]:
    """Counts over the rows and columns this reader can see. A file is done when nothing in its row is still to come."""
    got = conn.execute(
        f"""
        select count(*)::int as files,
               count(*) filter (where coalesce(c.open, 0) = 0)::int as files_done,
               count(*) filter (where c.failed > 0)::int as files_failed,
               coalesce(sum(c.open), 0)::int as open, coalesce(sum(c.answered), 0)::int as answered,
               coalesce(sum(c.flagged), 0)::int as flagged
        from (select r.row_id {VISIBLE_ROWS}) v
        left join lateral (
          select count(*) filter (where e.state in ('queued', 'running')) as open,
                 count(*) filter (where e.state = 'answered') as answered,
                 count(*) filter (where e.state = 'failed') as failed,
                 count(*) filter (where e.flag <> '') as flagged
          from grid_cell e join grid_column q on q.column_id = e.column_id
          where e.row_id = v.row_id and q.epoch between %(floor)s and %(ceiling)s and q.label_ids <@ %(labels)s::int[]
            and e.label_ids <@ %(labels)s::int[]
        ) c on true
        """,
        reader.args(grid_id),
    ).fetchone()
    return dict(got)


def pages_of(evidence: list[dict]) -> str:
    """Where the first source is, in a few characters: ``p. 12``, ``Debt!C2``."""
    if not evidence or evidence[0].get("missing"):
        return ""
    e = evidence[0]
    if e.get("cell"):
        return f"{e['sheet']}!{e['cell']}" if e.get("sheet") else e["cell"]
    return f"p. {e['page']}" if e.get("page") else e.get("sheet") or ""


def read_rows(
    conn,
    grid_id: str,
    reader: Reader,
    *,
    row_ids: list[str] | None = None,
    changed_since: str | None = None,
    offset: int = 0,
    limit: int = MAX_ROWS,
) -> list[dict[str, Any]]:
    """Rows with their cells, keeping each cell small: a page of 500 files by 30 questions is 15,000 of them."""
    rows = conn.execute(
        f"""
        select v.row_id, v.position, v.artifact_id, v.name, v.kind, v.page_count,
               coalesce(f.state, 'ready') as text_state, coalesce(f.error, '') as text_error,
               coalesce(f.notice, '') as notice, coalesce(f.pages_read, 0) as pages_read
        from (select r.row_id, row_number() over (order by r.position, r.row_id)::int as position,
                     r.position as raw_pos, r.artifact_id, r.changed_txid, a.name, a.kind, a.page_count, a.space_id {VISIBLE_ROWS}) v
        left join file_text f on f.artifact_id = v.artifact_id
        where (%(rows)s::text[] is null or v.row_id = any(%(rows)s))
          and (%(since)s::text is null or v.changed_txid >= %(since)s::text::xid8
               or f.state in ('waiting', 'reading') or f.finished_at > now() - make_interval(secs => %(recent)s)
               or exists (select 1 from grid_cell e join grid_column q on q.column_id = e.column_id
                          where e.row_id = v.row_id and e.changed_txid >= %(since)s::text::xid8
                            and q.epoch between %(floor)s and %(ceiling)s and q.label_ids <@ %(labels)s::int[]))
        order by v.raw_pos, v.row_id limit %(limit)s offset %(offset)s
        """,
        reader.args(
            grid_id,
            rows=row_ids,
            since=changed_since,
            recent=SECONDS_AFTER_READING,
            limit=limit,
            offset=offset,
        ),
    ).fetchall()
    out = {
        r["row_id"]: {
            **{
                k: r[k]
                for k in ("row_id", "position", "artifact_id", "name", "kind", "page_count", "text_state")
            },
            **{k: r[k] for k in ("text_error", "notice", "pages_read") if r[k]},
            "cells": {},
        }
        for r in rows
    }
    if not out:
        return []
    for c in conn.execute(
        """
        select e.row_id, e.column_id, e.state, e.error, e.flag, e.flag_reason, n.stated, n.value, n.display, n.confidence,
               n.kind, n.evidence, n.check_flag, q.answer_type
        from grid_cell e join grid_column q on q.column_id = e.column_id
        left join grid_answer n on n.answer_id = coalesce(e.correction_id, e.answer_id)
          and n.epoch between %(floor)s and %(ceiling)s and n.label_ids <@ %(labels)s::int[]
        where e.row_id = any(%(rows)s) and q.epoch between %(floor)s and %(ceiling)s and q.label_ids <@ %(labels)s::int[]
        """,
        reader.args(grid_id, rows=list(out)),
    ).fetchall():
        cell: dict[str, Any] = {"state": c["state"]}
        if c["stated"] is not None:
            cell |= {"text": c["display"][:CELL_TEXT], "stated": c["stated"]}
            if c["stated"] and c["answer_type"] in ("number", "date", "yes_no", "choice"):
                cell["value"] = c["value"]
            if c["kind"] != "agent":
                cell["checked_by_person"] = c["kind"]
            else:
                if c["confidence"]:
                    cell["confidence"] = c["confidence"]
                ev_list = c["evidence"] if isinstance(c["evidence"], list) else []
                if c["check_flag"] or any(isinstance(ev, dict) and ev.get("missing") for ev in ev_list):
                    cell["check_failed"] = True
            where = pages_of(c["evidence"])
            if where:
                cell["where"] = where
        if c["flag"]:
            cell |= {"flag": c["flag"], "flag_reason": c["flag_reason"]}
        if c["error"]:
            cell["error"] = c["error"]
        out[c["row_id"]]["cells"][c["column_id"]] = cell
    return list(out.values())


def change_cursor(conn) -> str:
    """Everything changed by a transaction at or after this one is still to be seen. Take it before reading."""
    return conn.execute("select pg_snapshot_xmin(pg_current_snapshot())::text as c").fetchone()["c"]
