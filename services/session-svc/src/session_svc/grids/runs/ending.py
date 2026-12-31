from __future__ import annotations

import logging

from conclave_db import after_commit
from conclave_labels import label_set_readable

from session_svc.automation.jobs import periodic
from session_svc.grids.runs.lifecycle import _end_run, _touch, lock_grid
from session_svc.grids.runs.planning import NOTIFY_FROM, RUNS_AHEAD, STUCK_SECONDS, feed
from session_svc.notifications.notify import notify
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.queueing import cancel_runs
from session_svc.tasks.supervised import supervise

log = logging.getLogger("conclave.grids")


def _tell_when_finished(conn, grid: dict, run: dict) -> None:
    left = conn.execute(
        """select count(*) filter (where state in ('waiting', 'started'))::int as open, count(*)::int as n,
                  count(distinct row_id)::int as files, count(distinct row_id) filter (where state = 'failed')::int as failed
           from grid_run where batch_id = %s""",
        (run["batch_id"],),
    ).fetchone()
    if left["open"] or left["n"] < NOTIFY_FROM:
        return
    batch_labels = set(grid["label_ids"])
    for r in conn.execute(
        """select r.label_ids || a.label_ids as label_ids
           from grid_run g join grid_row r using (row_id) join artifact a using (artifact_id)
           where g.batch_id = %s""",
        (run["batch_id"],),
    ).fetchall():
        batch_labels |= set(r["label_ids"])
    for c in conn.execute(
        """select q.label_ids from grid_column q
           where q.column_id in (select unnest(column_ids) from grid_run where batch_id = %s)""",
        (run["batch_id"],),
    ).fetchall():
        batch_labels |= set(c["label_ids"])
    done = f"Every file has been read: {left['files']} in all."
    if left["failed"]:
        done = f"{left['files'] - left['failed']} of {left['files']} files were read. The others say why they weren't."
    notify(
        conn,
        [run["requested_by"]],
        kind="grid.finished",
        title="Your review grid is ready",
        safe_title="Your review grid is ready",
        body=f"{grid['title']}. {done}",
        link=f"/grids/{grid['grid_id']}",
        space_id=grid["space_id"],
        epoch=grid["epoch"],
        label_ids=sorted(batch_labels),
        source={"grid_id": grid["grid_id"]},
        dedupe_key=f"grid:{run['batch_id']}",
        group_key=f"grid:{grid['grid_id']}",
        group_title="{n} updates on your review grid",
    )


def stop(conn, db, grid: dict, row_ids: list[str] | None = None, column_ids: list[str] | None = None) -> int:
    """Stop unfinished work, on some rows/columns or all. Answers already given stay. The caller holds the grid's lock."""
    runs = conn.execute(
        """update grid_run set state = 'cancelled', finished_at = now()
           where grid_id = %(g)s and state in ('waiting', 'started')
             and (%(rows)s::text[] is null or row_id = any(%(rows)s))
             and (%(cols)s::text[] is null or column_ids <@ %(cols)s::text[])
           returning run_id, launch_id""",
        {"g": grid["grid_id"], "rows": row_ids, "cols": column_ids},
    ).fetchall()
    n = conn.execute(
        """update grid_cell set replace_correction = false,
                  state = case when answer_id is null and correction_id is null then 'cancelled' else 'answered' end
           where grid_id = %(g)s and state in ('queued', 'running')
             and (%(rows)s::text[] is null or row_id = any(%(rows)s))
             and (%(cols)s::text[] is null or column_id = any(%(cols)s))""",
        {"g": grid["grid_id"], "rows": row_ids, "cols": column_ids},
    ).rowcount
    cancel_after_commit(conn, db, [r["run_id"] for r in runs if r["launch_id"]])
    return n


def cancel_after_commit(conn, db, run_ids: list[str]) -> None:
    """End these runs' tasks once the caller's changes are saved. If this fails they finish and are ignored."""
    if not run_ids:
        return

    def cancel() -> None:
        try:
            for run_id in run_ids:
                with db.tx() as after:
                    cancel_runs(after, purpose_ref=run_id)
        except Exception:
            log.exception("could not cancel grid runs; their results will be ignored")

    after_commit(conn, cancel)


def _open_grids(conn) -> list[dict]:
    return conn.execute(
        "select distinct grid_id as id, '' as rev from grid_run where state = 'started'"
    ).fetchall()


def tend_grid(conn, grid_id: str) -> float | None:
    """Give up on runs of this grid whose task ended without telling anyone, so that the next ones can start."""
    stuck = conn.execute(
        """select g.* from grid_run g left join agent_launch l using (launch_id) left join task t on t.task_id = l.task_id
           where g.grid_id = %(g)s and g.state = 'started'
             and (l.launch_id is null or (l.status in ('failed', 'cancelled') and l.created_at < now() - make_interval(secs => %(s)s))
                  or (t.status <> 'running' and t.ended_at < now() - make_interval(secs => %(s)s)))
           order by g.created_at""",
        {"g": grid_id, "s": STUCK_SECONDS},
    ).fetchall()
    if stuck and (grid := lock_grid(conn, grid_id)):
        for run in stuck:
            if _end_run(
                conn,
                run,
                "failed",
                "The agent stopped before it finished this file.",
                from_states=("started",),
            ):
                feed(conn, grid_id)
                _touch(conn, grid)
                _tell_when_finished(conn, grid, run)
    working = conn.execute(
        "select 1 from grid_run where grid_id = %s and state = 'started' limit 1", (grid_id,)
    ).fetchone()
    return 60 if working else None


supervise("grid", open=_open_grids, tend=tend_grid)


@periodic("grid-feed", seconds=2)
def feed_waiting(conn) -> int:
    """Start runs whose file has just been read."""
    from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "data_rooms"):
        return 0
    ready = conn.execute(
        """select distinct g.grid_id from grid_run g join grid_row r using (row_id) left join file_text f using (artifact_id)
           where g.state = 'waiting' and coalesce(f.state, 'ready') in ('ready', 'no_text', 'failed')
             and (coalesce(f.state, 'ready') <> 'ready'
                  or (select count(*) from grid_run o where o.grid_id = g.grid_id and o.state = 'started') < %s)
           limit 500""",
        (RUNS_AHEAD,),
    ).fetchall()
    fed = 0
    for g in ready:
        if fed >= 50:
            break
        grid = conn.execute(
            "select * from grid where grid_id = %s for update skip locked", (g["grid_id"],)
        ).fetchone()
        if grid and is_feature_enabled(conn, "data_rooms", grid["created_by"], space_id=grid["space_id"]):
            feed(conn, grid["grid_id"])
            _touch(conn, grid)
            fed += 1
    return fed


def readable_by_space(conn, space: dict, label_ids: list[int]) -> bool:
    """Whether everyone here, and so an agent working here, may read content with these labels."""
    info = epoch_info(conn, space["space_id"], space["current_epoch"])
    return bool(info) and label_set_readable(label_ids, set(info["permitted_label_ids"]))
