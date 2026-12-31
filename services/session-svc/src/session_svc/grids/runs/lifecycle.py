from __future__ import annotations

from session_svc.grids.runs.prompting import _open_columns
from session_svc.live.hub.live_hub import hub
from session_svc.tasks.launches.outcomes import Outcome

FILE_LOCKED_OUT = "Someone joined this room after this file was added, so agents can't read it. Upload it again to include it."


def _touch(conn, grid: dict) -> None:
    conn.execute("update grid set updated_at = now() where grid_id = %s", (grid["grid_id"],))
    hub.publish_space_event(grid["space_id"], "grid", epoch=grid["epoch"], conn=conn)


def lock_grid(conn, grid_id: str) -> dict | None:
    return conn.execute("select * from grid where grid_id = %s for update", (grid_id,)).fetchone()


def fail_cells(conn, row_id: str, columns: list[dict], error: str) -> None:
    """Record why there is no answer. A cell that already has one keeps showing it, next to the reason."""
    for c in columns:
        conn.execute(
            """update grid_cell set state = case when answer_id is null and correction_id is null then 'failed' else 'answered' end,
                      error = %s, replace_correction = false
               where row_id = %s and column_id = %s and attempt = %s and state in ('queued', 'running')""",
            (error[:400], row_id, c["column_id"], c["attempt"]),
        )


def _end_run(
    conn, run: dict, state: str, error: str = "", *, from_states: tuple[str, ...] = ("waiting", "started")
) -> bool:
    updated = conn.execute(
        "update grid_run set state = %s, error = %s, finished_at = now() where run_id = %s and state = any(%s)",
        (state, error[:400], run["run_id"], list(from_states)),
    ).rowcount
    if not updated:
        return False
    if state == "failed":
        fail_cells(conn, run["row_id"], _open_columns(conn, run), error)
    return True


_HOPELESS = ("not in this space", "account is inactive", "archived", "room is closed", "spending cap")


def _plain_error(outcome: Outcome) -> str:
    text = (outcome.error or "").strip()
    known = {
        "didn't match the requested format": "The agent's answers came back in a form that couldn't be used.",
        "blocked by the flow check": "The answers were held back because not everyone here may read what they came from.",
        "before newer room members joined": FILE_LOCKED_OUT,
        "not in this space": "The person who asked is no longer in this space, so agents can't answer for them.",
        "account is inactive": "The person who asked no longer has an active account.",
        "archived": "This session is archived. Unarchive it to carry on.",
        "room is closed": "This room is closed.",
        "spending cap": "This month's spending cap has been reached. Ask again once an admin has raised it.",
        "too large": "The agent's answers were too long to save.",
        "token": "The agent ran out of its reading limit before it finished this file.",
        "budget": "The agent ran out of its reading limit before it finished this file.",
    }
    for key, plain in known.items():
        if key in text:
            return plain
    return "The agent stopped before it finished this file."
