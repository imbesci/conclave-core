from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.monitors.store import Viewer as MonitorViewer
from session_svc.monitors.store import detail as monitor_detail
from session_svc.monitors.store import summaries as monitor_summaries
from session_svc.platform_tools.reading.common import _require_task_tool
from session_svc.platform_tools.task_access import NOT_PRIVATE, acting_for_task


def add_monitors_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/monitors/{monitor_id}")
    def read_monitor_for_task(task_id: str, monitor_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "monitors.read")
            scope = MonitorViewer(
                task["requested_by"], min_ep, frozenset(permitted), max_epoch=int(task["epoch"])
            )
            m = conn.execute(
                "select * from monitor where monitor_id = %s and space_id = %s",
                (monitor_id, space["space_id"]),
            ).fetchone()
            if not m or not scope.may_read(m):
                raise HTTPException(404, "no such monitor in this conversation")
            info = monitor_detail(conn, m, scope)
            labels = sorted(set(m["label_ids"] or []))
            log_reads(
                conn,
                task,
                "monitors",
                [(m["monitor_id"], labels, {"kind": "monitor", "title": m["name"], "untrusted": True})],
            )
            return {**info, "label_ids": labels}

    @router.get("/v1/tasks/{task_id}/all-monitors")
    def list_all_monitors_for_task(task_id: str, limit: int = 50, _=AgentsOrCoreCaller) -> dict:
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "monitors.list_all")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            scopes = {
                sid: MonitorViewer(acting.reach.principal_id, r.since, acting.reach.labels)
                for sid, r in acting.reach.rooms.items()
            }
            if not scopes:
                return {"monitors": [], "count": 0}
            rows = conn.execute(
                """select m.* from monitor m
                   join unnest(%s::text[], %s::int[]) as v(space_id, min_epoch) on v.space_id = m.space_id
                   where m.epoch >= v.min_epoch and m.label_ids <@ %s::int[]
                   order by (m.state in ('confirm', 'attention')) desc, m.created_at desc limit %s""",
                (list(scopes), [s.min_epoch for s in scopes.values()], sorted(acting.reach.labels), cap),
            ).fetchall()
            out = monitor_summaries(conn, rows, scopes)
            labels = sorted({lid for r in rows for lid in (r["label_ids"] or [])})
            if rows:
                log_reads(
                    conn,
                    task,
                    "monitors",
                    [
                        (
                            "all_monitors",
                            labels,
                            {"kind": "monitor", "title": "All monitors", "untrusted": True},
                        )
                    ],
                )
            return {"monitors": out, "count": len(out), "label_ids": labels}
