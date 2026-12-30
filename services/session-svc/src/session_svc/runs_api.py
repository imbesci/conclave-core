"""Every agent run that goes on in the firm, for whoever holds ``runs.manage``, and stopping one.

Holding it opens no room. What was asked is shown only to someone who may read it in the room itself; of any other run
they see who started it, when, and in what kind of room, which is enough to find the person and to stop it.
"""

from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .notify import notify
from .permissions import require_permission
from .tasks_api import end_run
from .viewer_access import compliance_may_see_space_item, hidden_thread_roots, own_rooms_scope

MAX_RUNS = 500
MAX_PROMPT = 300

_RUNNING = """
select t.task_id, t.space_id, t.epoch, t.requested_by, t.agent_role, t.purpose, t.thread_root_id, t.created_at,
       p.display_name as requested_by_name, p.is_service as unattended,
       s.name as space_name, s.kind as space_kind, d.display_name as division_name,
       sm.joined_epoch,
       q.body->>'prompt' as prompt, q.body->>'model_id' as model_id, q.label_ids as prompt_label_ids,
       exists (select 1 from task c join approval a using (task_id)
               where c.root_task_id = t.task_id and a.status = 'pending') as waits_for_approval,
       exists (select 1 from agent_question aq where aq.task_id = t.task_id and aq.status = 'pending') as waits_for_answer,
       (select count(*)::int from task c
        where c.root_task_id = t.task_id and c.parent_task_id is not null and c.status = 'running') as subagents
from task t
join principal p on p.principal_id = t.requested_by
join space s on s.space_id = t.space_id
left join division d on d.division_id = s.division_id
left join space_member sm on sm.space_id = t.space_id and sm.principal_id = %s
left join lateral (select m.body, m.label_ids from message m
                   where m.task_id = t.task_id and m.space_id = t.space_id and m.kind = 'task' order by m.created_at limit 1) q on true
where t.status = 'running' and t.parent_task_id is null and t.purpose <> 'widget'
order by t.created_at
limit %s
"""


class StopIn(BaseModel):
    actor: str
    reason: str = Field(default="", max_length=500)


def _readable(conn, rows: list[dict], viewer: str) -> tuple[set[str], bool]:
    """The runs this person may read as a member of their room, and whether they have oversight of division rooms."""
    mine = own_rooms_scope(conn, viewer)
    # Asked again after overdue access was taken away, which may have ended a membership.
    member = {
        r["space_id"]: int(r["joined_epoch"])
        for r in conn.execute("select space_id, joined_epoch from space_member where principal_id = %s", (viewer,)).fetchall()
    }
    oversight = compliance_may_see_space_item(conn, {"kind": "division"}, viewer)
    by_room: dict[str, list[dict]] = {}
    out: set[str] = set()
    for r in rows:
        if r["space_id"] in member:
            by_room.setdefault(r["space_id"], []).append(r)
    for space_id, runs in by_room.items():
        since = member[space_id] if runs[0]["space_kind"] == "private" else 0
        hidden = hidden_thread_roots(conn, {"space_id": space_id}, since, mine, (r["thread_root_id"] for r in runs))
        out |= {
            r["task_id"]
            for r in runs
            if r["epoch"] >= since
            and r["thread_root_id"] not in hidden
            and label_set_readable(r["prompt_label_ids"] or [], mine)
        }
    return out, oversight


def _view(r: dict, may_open: bool, oversight: bool) -> dict[str, Any]:
    keys = (
        "task_id", "requested_by", "requested_by_name", "unattended", "agent_role", "purpose", "created_at", "space_kind",
        "division_name", "model_id", "waits_for_approval", "waits_for_answer", "subagents",
    )  # fmt: skip
    overseen = oversight and r["space_kind"] == "division"
    readable = may_open or overseen
    # A room's name can give away the deal it is about, and not everybody is shown a division's rooms either.
    named = overseen or r["joined_epoch"] is not None
    prompt = " ".join((r["prompt"] or "").split())
    return {
        **{k: r[k] for k in keys},
        "space_name": r["space_name"] if named else None,
        # The run's own page is for members of its room.
        "can_open": may_open,
        "prompt": (prompt[:MAX_PROMPT] + ("…" if len(prompt) > MAX_PROMPT else "")) if readable and prompt else None,
    }


def build_runs_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/admin/runs")
    def running(viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, viewer, "runs.manage")
            rows = conn.execute(_RUNNING, (viewer, MAX_RUNS + 1)).fetchall()
            more = len(rows) > MAX_RUNS
            rows = rows[:MAX_RUNS]
            mine, oversight = _readable(conn, rows, viewer)
            now = conn.execute("select now() as at").fetchone()["at"]
        return {"now": now, "more": more, "runs": [_view(r, r["task_id"] in mine, oversight) for r in rows]}

    @router.post("/v1/admin/runs/{task_id}/stop")
    def stop(task_id: str, body: StopIn, _=EdgeOrCoreCaller) -> dict:
        """End a run at once, whether or not its agent still reacts: from here on it is refused every tool, its place in
        the room's limit is free, and what it was waiting for is closed."""
        reason = " ".join(body.reason.replace("\x00", "").split())
        with db.tx() as conn:
            admin = require_permission(conn, body.actor, "runs.manage")
            task = conn.execute("select * from task where task_id = %s for update", (task_id,)).fetchone()
            if not task or task["parent_task_id"] is not None:
                raise HTTPException(404, "unknown run")
            if task["status"] != "running":
                raise HTTPException(409, "this run is already over")
            # Who stopped somebody else's run, and why: the task itself only says that it was cancelled. Nothing but the
            # audit ledger needs to know, so that is where it is written.
            conn.execute(
                """insert into audit_event (stream, record_id, op, record)
                   values ('run_stop', %(task)s, 'insert', jsonb_build_object(
                     'task_id', %(task)s::text, 'space_id', %(space)s::text, 'requested_by', %(asked)s::text,
                     'stopped_by', %(by)s::text, 'reason', %(why)s::text, 'stopped_at', now()))""",
                {"task": task_id, "space": task["space_id"], "asked": task["requested_by"], "by": body.actor, "why": reason},
            )
            end_run(conn, task_id, "cancelled")
            # The feature that started a background run shows this as the reason.
            conn.execute(
                "update task set result = %s where task_id = %s and result is null",
                (json.dumps({"error": "an administrator stopped the run"}), task_id),
            )
            if task["requested_by"] != body.actor:
                card = conn.execute(
                    "select message_id from message where task_id = %s and space_id = %s and kind = 'task' order by created_at limit 1",
                    (task_id, task["space_id"]),
                ).fetchone()
                link = f"/spaces/{task['space_id']}" + (f"/messages/{card['message_id']}" if card else "")
                notify(
                    conn, [task["requested_by"]], kind="run.stopped", title=f"{admin['display_name']} stopped your agent run",
                    body=reason, link=link, space_id=task["space_id"], epoch=task["epoch"],
                    source={"task_id": task_id}, dedupe_key=f"run-stopped:{task_id}",
                )  # fmt: skip
        return {"task_id": task_id, "status": "cancelled"}

    return router
