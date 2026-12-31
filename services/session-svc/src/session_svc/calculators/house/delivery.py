from __future__ import annotations

import logging
from typing import Any

from session_svc.calculators.house.answer_check import Checked, check_answer
from session_svc.calculators.house.runs import rules_for_task
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.spaces.epochs import epoch_info

log = logging.getLogger(__name__)


def check_for_delivery(db, task_id: str, text: str) -> Checked:
    """The check of an answer that is about to be posted. Never raises: a check that fails must not lose the answer.

    It has a transaction of its own, before delivery locks the room: reading a long answer must not keep others waiting.
    The run has ended by then, so nothing it rests on can change in between.
    """
    try:
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task or task["status"] != "running" or task["parent_task_id"] is not None:
                return Checked()
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            info = epoch_info(conn, task["space_id"], task["epoch"])
            permitted = set(info["permitted_label_ids"]) if info else set()
            min_ep = _room_file_min_epoch(conn, space)
            rules = rules_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            return check_answer(conn, task, space, text, rules, min_ep=min_ep, permitted=permitted)
    except Exception:
        log.exception("house calculator check failed for task %s", task_id)
        return Checked()


def without_the_room(checked: Checked) -> Checked:
    """For an answer that goes to somebody who may have left the room: which calculator it was stays behind."""
    return Checked(
        runs=[
            {k: v for k, v in r.items() if k not in ("calc_id", "slug", "scenario_id")} for r in checked.runs
        ],
        more_runs=checked.more_runs,
        missing=[{k: m[k] for k in ("figure", "status", "stated")} for m in checked.missing],
    )


def text_with_notes(body: dict[str, Any]) -> str:
    """An answer's text and what its readers must know about its figures, for where only text is shown."""
    text, note = str(body.get("text") or ""), str(body.get("figure_notes") or "")
    return f"{note}\n\n{text}" if note else text
