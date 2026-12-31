from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.automation.workflows.access import (
    _can_manage_workflow,
    _can_view_workflow,
    _filter_run_for_viewer,
    _viewer_space_floor,
)
from session_svc.automation.workflows.runs import launch_workflow_run
from session_svc.automation.workflows.schemas import MAX_MANUAL_RUNS_PER_HOUR, WorkflowRunIn
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def _run_workflow_now(workflow_id: str, body: WorkflowRunIn, db: Database) -> dict:
    with db.tx() as conn:
        actor_row = require_active_principal(conn, body.actor)
        expire_wall_crossings(conn, principal_id=body.actor)
        wf = conn.execute("select * from workflow_agent where workflow_id = %s", (workflow_id,)).fetchone()
        if not wf or not _can_view_workflow(conn, wf, body.actor):
            raise HTTPException(404, "unknown workflow")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "workflows", body.actor, space_id=wf.get("space_id")):
            raise HTTPException(403, "Autonomous workflows are disabled by feature flag policy.")
        is_manager = _can_manage_workflow(conn, wf, body.actor)
        if wf["run_as"] == "owner":
            if not is_manager:
                raise HTTPException(403, "only the workflow owner may run this workflow")
        elif not is_manager and (
            not wf.get("space_id")
            or not conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (wf["space_id"], body.actor),
            ).fetchone()
        ):
            raise HTTPException(403, "not authorized to run this workflow")
        recent_manual = conn.execute(
            """select count(*)::int as n from workflow_run
                   where workflow_id = %s and trigger_kind = 'manual'
                     and started_at >= now() - interval '1 hour'""",
            (workflow_id,),
        ).fetchone()["n"]
        if recent_manual >= MAX_MANUAL_RUNS_PER_HOUR:
            raise HTTPException(429, f"manual run limit ({MAX_MANUAL_RUNS_PER_HOUR}/hour) reached")
        manual_untrusted = bool(
            wf["run_as"] == "space_service"
            and body.input.strip()
            and (not is_manager or not actor_row.get("can_act", False))
        )
        run = launch_workflow_run(
            conn,
            wf,
            trigger_id=None,
            trigger_kind="manual",
            event_ids=[],
            chain_depth=0,
            untrusted=manual_untrusted,
            manual_input=body.input,
            manual_actor=body.actor,
        )
    return run


def _list_workflow_runs(workflow_id: str, viewer: str, limit: int, db: Database) -> list[dict]:
    with db.tx() as conn:
        require_active_principal(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        wf = conn.execute("select * from workflow_agent where workflow_id = %s", (workflow_id,)).fetchone()
        if not wf or not _can_view_workflow(conn, wf, viewer):
            raise HTTPException(404, "unknown workflow")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "workflows", viewer, space_id=wf.get("space_id")):
            raise HTTPException(403, "Autonomous workflows are disabled by feature flag policy.")
        is_mem, sp_kind, min_ep = _viewer_space_floor(conn, wf.get("space_id"), viewer)
        mine = set(viewer_permitted(conn, viewer))
        rows = conn.execute(
            "select * from workflow_run where workflow_id = %s order by started_at desc limit %s",
            (workflow_id, max(1, min(limit, 100))),
        ).fetchall()
        out: list[dict] = []
        for r in rows:
            filtered = _filter_run_for_viewer(
                r, is_member=is_mem, space_kind=sp_kind, min_epoch=min_ep, mine=mine
            )
            if filtered is not None:
                out.append(filtered)
        return out


def _list_workflow_state_for_viewer(workflow_id: str, viewer: str, db: Database) -> list[dict]:
    with db.tx() as conn:
        require_active_principal(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        wf = conn.execute("select * from workflow_agent where workflow_id = %s", (workflow_id,)).fetchone()
        if not wf or not _can_view_workflow(conn, wf, viewer):
            raise HTTPException(404, "unknown workflow")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "workflows", viewer, space_id=wf.get("space_id")):
            raise HTTPException(403, "Autonomous workflows are disabled by feature flag policy.")
        is_mem, sp_kind, min_ep = _viewer_space_floor(conn, wf.get("space_id"), viewer)
        if not is_mem:
            return []
        mine = viewer_permitted(conn, viewer)
        rows = conn.execute(
            "select state_key, value, epoch, label_ids, untrusted, updated_by_task_id, updated_at from workflow_state where workflow_id = %s order by state_key",
            (workflow_id,),
        ).fetchall()
        return [
            r
            for r in rows
            if (sp_kind != "private" or int(r["epoch"]) >= min_ep)
            and label_set_readable(r["label_ids"], mine)
        ]


def add_running_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/workflows/{workflow_id}/run")
    def run_workflow_now(workflow_id: str, body: WorkflowRunIn, _=EdgeOrCoreCaller) -> dict:
        return _run_workflow_now(workflow_id, body, db)

    @router.get("/v1/workflows/{workflow_id}/runs")
    def list_workflow_runs(workflow_id: str, viewer: str, limit: int = 25, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_workflow_runs(workflow_id, viewer, limit, db)

    @router.get("/v1/workflows/{workflow_id}/state")
    def list_workflow_state_for_viewer(workflow_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_workflow_state_for_viewer(workflow_id, viewer, db)
