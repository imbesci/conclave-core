from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id

from session_svc.grids.checks import Checked, FileText, check_answer
from session_svc.grids.questions.dates import rule_flag
from session_svc.grids.runs.ending import _tell_when_finished
from session_svc.grids.runs.lifecycle import _HOPELESS, _end_run, _plain_error, _touch, fail_cells, lock_grid
from session_svc.grids.runs.planning import PURPOSE, RESTARTS, feed
from session_svc.grids.runs.prompting import _open_columns
from session_svc.tasks.launches.outcomes import Outcome, on_result


@on_result(PURPOSE)
def take_result(conn, outcome: Outcome) -> None:
    seen = conn.execute("select * from grid_run where run_id = %s", (outcome.purpose_ref,)).fetchone()
    if not seen or seen["state"] != "started":
        return
    checked: dict[str, Checked | str] = {}
    if outcome.status == "done":
        checked = _check_all(conn, seen, outcome)
    grid = lock_grid(conn, seen["grid_id"])
    run = conn.execute("select * from grid_run where run_id = %s for update", (seen["run_id"],)).fetchone()
    if not grid or not run or run["state"] != "started":
        return
    if outcome.status == "done":
        _apply(conn, grid, run, checked, outcome)
        conn.execute(
            "update grid_run set state = 'done', finished_at = now() where run_id = %s", (run["run_id"],)
        )
    elif any(why in (outcome.error or "") for why in _HOPELESS):
        for other in conn.execute(
            "select * from grid_run where grid_id = %s and requested_by = %s and state = 'waiting'",
            (grid["grid_id"], run["requested_by"]),
        ).fetchall():
            _end_run(conn, other, "failed", _plain_error(outcome))
        _end_run(conn, run, "failed", _plain_error(outcome))
    elif run["restarts"] < RESTARTS:
        conn.execute(
            "update grid_run set state = 'waiting', restarts = restarts + 1, launch_id = null where run_id = %s",
            (run["run_id"],),
        )
        conn.execute(
            "update grid_cell set state = 'queued' where row_id = %s and column_id = any(%s) and state = 'running'",
            (run["row_id"], [c["column_id"] for c in _open_columns(conn, run)]),
        )
    else:
        _end_run(conn, run, "failed", _plain_error(outcome))
    feed(conn, grid["grid_id"])
    _touch(conn, grid)
    _tell_when_finished(conn, grid, run)


def _check_all(conn, run: dict, outcome: Outcome) -> dict[str, Checked | str]:
    """Each question's checked answer, or why there is none. The first answer to a question wins."""
    file = conn.execute(
        """select r.artifact_id, coalesce(f.notice, '') as notice from grid_row r left join file_text f using (artifact_id)
           where r.row_id = %s""",
        (run["row_id"],),
    ).fetchone()
    if not file:
        return {}
    text = FileText(conn, file["artifact_id"])
    given: dict[str, dict] = {}
    for a in outcome.result.get("answers") or []:
        given.setdefault(a["question"], a)
    out: dict[str, Checked | str] = {}
    columns = {
        c["column_id"]: c
        for c in conn.execute(
            "select * from grid_column where column_id = any(%s)", (run["column_ids"],)
        ).fetchall()
    }
    for i, column_id in enumerate(run["column_ids"]):
        answer, column = given.get(f"q{i + 1}"), columns.get(column_id)
        if not column:
            continue
        if not answer:
            out[column_id] = "The agent skipped this question."
            continue
        try:
            out[column_id] = check_answer(
                text, column, answer, task_id=outcome.task_id, notice=file["notice"]
            )
        except ValueError as exc:
            said = str(answer.get("value") or "").strip()[:120]
            out[column_id] = (
                f"The agent's answer didn't fit this column: “{said}” ({exc})"
                if said
                else "The agent gave no answer."
            )
    return out


def flag_of(
    column: dict, *, stated: bool, value: Any, agent_flag: str = "", check_flag: str = ""
) -> tuple[str, str]:
    """``(kind, reason)`` for a cell: the column's own rule first, then what the agent raised, then failed checks."""
    ruled = rule_flag(column.get("flag_rule"), stated, value, column)
    reasons = [r for r in (ruled, agent_flag, check_flag) if r]
    kind = "rule" if ruled else "agent" if agent_flag else "check" if check_flag else ""
    return kind, " · ".join(r.rstrip(".") for r in reasons) if len(reasons) > 1 else "".join(reasons)


def add_answer(
    conn,
    *,
    row: dict,
    column: dict,
    attempt: int,
    kind: str,
    checked: Checked,
    by: str,
    label_ids: list[int],
    epoch: int,
    reason: str = "",
    task_id: str | None = None,
) -> str:
    answer_id = new_id("gan")
    conn.execute(
        """insert into grid_answer (answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind, question,
             stated, value, display, confidence, reasons, agent_flag, check_flag, evidence, created_by, reason, task_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            answer_id,
            row["grid_id"],
            row["row_id"],
            column["column_id"],
            row["space_id"],
            epoch,
            label_ids,
            attempt,
            kind,
            column["question"],
            checked.stated,
            json.dumps(checked.value),
            checked.display,
            checked.confidence if kind == "agent" else None,
            checked.reasons,
            checked.agent_flag,
            checked.check_flag,
            json.dumps(checked.evidence),
            by,
            reason,
            task_id,
        ),
    )
    conn.execute(
        """update grid_row set label_ids = (select coalesce(array_agg(distinct l order by l), '{}') from unnest(label_ids || %s::int[]) l)
           where row_id = %s and not (%s::int[] <@ label_ids)""",
        (label_ids, row["row_id"], label_ids),
    )
    return answer_id


def _apply(conn, grid: dict, run: dict, checked: dict[str, Checked | str], outcome: Outcome) -> None:
    row = conn.execute("select * from grid_row where row_id = %s", (run["row_id"],)).fetchone()
    for column in _open_columns(conn, run):
        got = checked.get(column["column_id"], "The agent skipped this question.")
        if isinstance(got, str):
            fail_cells(conn, run["row_id"], [column], got)
            continue
        labels = sorted({*outcome.label_ids, *row["label_ids"], *column["label_ids"], *grid["label_ids"]})
        answer_id = add_answer(
            conn,
            row=row,
            column=column,
            attempt=column["attempt"],
            kind="agent",
            checked=got,
            by=outcome.requested_by,
            label_ids=labels,
            epoch=max(outcome.epoch or 0, row["epoch"]),
            task_id=outcome.task_id,
        )
        keep = column["correction_id"] and not column["replace_correction"]
        kind, reason = flag_of(
            column, stated=got.stated, value=got.value, agent_flag=got.agent_flag, check_flag=got.check_flag
        )
        conn.execute(
            """update grid_cell set state = 'answered', error = '', answer_id = %s, replace_correction = false,
                      correction_id = case when %s then correction_id end,
                      flag = case when %s then flag else %s end, flag_reason = case when %s then flag_reason else %s end
               where row_id = %s and column_id = %s""",
            (answer_id, bool(keep), bool(keep), kind, bool(keep), reason, run["row_id"], column["column_id"]),
        )
