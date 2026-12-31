"""The board: each person's home page, made of widgets that read the firm's data with that person's own access.

A widget is a recipe, not code: which question to ask of a data source (`WidgetQuery`) and which block shows the answer.
The browser draws the blocks, so nothing anybody or any agent writes here can run.

How one is read again:
1. The agents API asks which widgets are due (`/v1/widget-reads`). That opens one short task in the person's own
   workspace, allowed to use `store1.query` and nothing else. No model runs.
2. It calls the data source with a token the broker makes for that task. The broker's checks, the row rules of the data
   source, the read log and the audit trail are the same as for an agent's read.
3. It hands the answers in (`/done`), which stores them with the labels they were made from and ends the task.

A stored answer is shown only while its owner may read everything it was made from, checked at every view.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _ensure_personal_space
from session_svc.widgets.board import _board, _current_epoch, _due, _own, _stored_rows, widgets_of
from session_svc.widgets.presets import PRESETS
from session_svc.widgets.schemas import OrderIn, ReadsDoneIn, ReadsIn, WidgetIn, WidgetPatchIn
from session_svc.widgets.spec import (
    FIELDS,
    KINDS,
    MAX_READS_PER_MINUTE,
    PREVIEW,
    TOOL,
    AgentsOrCoreCaller,
    WidgetSpec,
)
from session_svc.widgets.storage import _one_at_a_time, _require, _seed, add_widget, change_widget


def build_widgets_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/board")
    def board(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            _seed(conn, viewer)
            return _board(conn, viewer)

    @router.get("/v1/widget-sources")
    def sources(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """What a widget can be made of: the records, their fields, and ready-made ones to start from."""
        with db.tx() as conn:
            _require(conn, viewer)
        return {"kinds": KINDS, "fields": FIELDS, "presets": PRESETS}

    @router.post("/v1/widgets", status_code=201)
    def add(body: WidgetIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            widget_id = add_widget(
                conn,
                body.actor,
                title=body.title,
                spec=body.spec,
                size=body.size,
                refresh_minutes=body.refresh_minutes,
            )
            return {"widget_id": widget_id}

    @router.patch("/v1/widgets/{widget_id}")
    def change(widget_id: str, body: WidgetPatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            act_as(conn, body.actor)
            _require(conn, body.actor)
            was = _own(conn, widget_id, body.actor)
            change_widget(
                conn,
                was,
                title=body.title,
                spec=body.spec,
                size=body.size,
                refresh_minutes=body.refresh_minutes,
            )
            return {"widget_id": widget_id}

    @router.delete("/v1/widgets/{widget_id}")
    def remove(widget_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            act_as(conn, actor)
            _require(conn, actor)
            _own(conn, widget_id, actor)
            from session_svc.widgets.sharing.shares import end_for_widget

            end_for_widget(conn, widget_id, actor)
            conn.execute("delete from widget where widget_id = %s", (widget_id,))
            return {"ok": True}

    @router.put("/v1/board/order")
    def order(body: OrderIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Put the widgets in this order. Ones not named, such as one just added in another tab, go after them."""
        with db.tx() as conn:
            act_as(conn, body.actor)
            _require(conn, body.actor)
            _one_at_a_time(conn, body.actor)
            have = [
                r["widget_id"]
                for r in conn.execute(
                    "select widget_id from widget where owner_id = %s and share_id is null order by position, created_at, widget_id",
                    (body.actor,),
                ).fetchall()
            ]
            named = [w for w in dict.fromkeys(body.widget_ids) if w in have]
            wanted = named + [w for w in have if w not in named]
            conn.execute(
                """update widget w set position = n.i::int from unnest(%s::text[]) with ordinality as n (widget_id, i)
                   where w.widget_id = n.widget_id and w.position is distinct from n.i::int""",
                (wanted,),
            )
            return {"ok": True}

    @router.post("/v1/widget-reads")
    def begin(body: ReadsIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require(conn, body.viewer)
            _one_at_a_time(conn, body.viewer)
            expire_wall_crossings(conn, principal_id=body.viewer)
            space_id = _ensure_personal_space(conn, body.viewer)
            now, epoch = datetime.now(UTC), _current_epoch(conn, body.viewer)
            conn.execute(
                """update task set status = 'failed', ended_at = now()
                   where requested_by = %s and purpose = 'widget' and status = 'running' and created_at < now() - interval '2 minutes'""",
                (body.viewer,),
            )
            if body.preview:
                if body.preview.type != "data":
                    raise HTTPException(422, "only a data widget can be previewed")
                reads = [(PREVIEW, body.preview)]
            else:
                from session_svc.widgets.team_boards import boards_named

                mine = viewer_permitted(conn, body.viewer)
                on = [None, *boards_named(conn, body.viewer, body.widget_ids or [])]
                reads = [
                    (w["widget_id"], WidgetSpec.model_validate(w["spec"]))
                    for share_id in on
                    for w in widgets_of(conn, body.viewer, mine, share_id)
                    if (body.widget_ids is None or w["widget_id"] in body.widget_ids)
                    and _due(
                        w, epoch, now, force=body.force or not label_set_readable(w["answer_labels"], mine)
                    )
                ]
            if not reads:
                return {"task_id": None, "reads": []}
            recent = conn.execute(
                "select count(*)::int as n from task where requested_by = %s and purpose = 'widget' and created_at > now() - interval '1 minute'",
                (body.viewer,),
            ).fetchone()["n"]
            if recent >= MAX_READS_PER_MINUTE:
                raise HTTPException(429, "that is a lot of refreshing; try again in a minute")
            task_id = new_id("t")
            conn.execute(
                """insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, root_task_id, scope, purpose, title)
                   values (%s, %s, %s, %s, 'widget', 1, %s, %s, 'widget', 'Board refresh')""",
                (task_id, space_id, epoch, body.viewer, task_id, [TOOL]),
            )
            if not body.preview:
                conn.execute(
                    """insert into widget_result (widget_id, task_id, reading_at, tried_at) select w, %s, now(), now() from unnest(%s::text[]) as w
                       on conflict (widget_id) do update set task_id = excluded.task_id, reading_at = now(), tried_at = now()""",
                    (task_id, [k for k, _spec in reads]),
                )
            server, _dot, tool = TOOL.partition(".")
            return {
                "task_id": task_id,
                "reads": [
                    {"key": k, "server": server, "tool": tool, "args": s.args(now)}
                    for k, s in reads
                    if s.query
                ],
            }

    @router.post("/v1/widget-reads/{task_id}/done")
    def done(task_id: str, body: ReadsDoneIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            task = conn.execute(
                "select * from task where task_id = %s and purpose = 'widget' for update", (task_id,)
            ).fetchone()
            if not task:
                raise HTTPException(404, "unknown widget read")
            if task["status"] != "running":
                raise HTTPException(409, f"this read is {task['status']}")
            read = {
                r["label_id"]
                for r in conn.execute(
                    "select distinct label_id from read_log where root_task_id = %s", (task_id,)
                ).fetchall()
            }
            for r in body.results:
                if r.key == PREVIEW:
                    continue
                if r.error is not None or r.rows is None:
                    conn.execute(
                        """update widget_result set error = %s, reading_at = null, tried_at = now(),
                                  rows = case when %s then null else rows end, fetched_at = case when %s then null else fetched_at end
                           where widget_id = %s and task_id = %s""",
                        (
                            (r.error or "the data source sent nothing back")[:300],
                            r.denied,
                            r.denied,
                            r.key,
                            task_id,
                        ),
                    )
                    continue
                labels = set(r.label_ids)
                if not labels <= read:
                    raise HTTPException(422, "this answer names labels its task never read")
                conn.execute(
                    """update widget_result set rows = %s, label_ids = %s, epoch = %s, error = null, reading_at = null,
                              fetched_at = now(), tried_at = now()
                       where widget_id = %s and task_id = %s""",
                    (json.dumps(_stored_rows(r.rows)), sorted(labels or read), task["epoch"], r.key, task_id),
                )
            conn.execute("update widget_result set reading_at = null where task_id = %s", (task_id,))
            ok = any(r.error is None for r in body.results)
            conn.execute(
                "update task set status = %s, ended_at = now() where task_id = %s",
                ("done" if ok else "failed", task_id),
            )
            return {"ok": True}

    return router
