from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.automation.workflows.access import _can_view_workflow
from session_svc.automation.workflows.definitions import make_workflow
from session_svc.automation.workflows.schemas import TriggerSpecIn, WorkflowIn
from session_svc.automation.workflows.triggers import _replace_triggers, _validate_triggers
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.governance.content_guard.checking import classify_text_to_label_ids
from session_svc.platform_tools.reading.common import _require_task_tool
from session_svc.platform_tools.reading.schemas import WorkflowInstantiateToolIn, WorkflowUpdateDraftIn
from session_svc.platform_tools.task_access import NOT_PRIVATE, check_person, is_alone
from session_svc.spaces.membership.task_context import _context_label_set


def _list_workflows_for_task(task_id: str, scope: str, db: Database) -> dict:
    with db.tx() as conn:
        task, space, _min_ep, permitted = _require_task_tool(conn, task_id, "workflows.list")
        who = check_person(conn, task, space, "workflows.list")
        viewer = who.principal_id
        alone = is_alone(conn, space)
        rows = conn.execute("select * from workflow_agent order by updated_at desc limit 200").fetchall()
        items = []
        seen_labels: set[int] = set()
        for r in rows:
            if scope != "all" and r["scope"] != scope:
                continue
            if r["scope"] == "user" and not alone:
                continue
            if r["scope"] == "space" and not alone and r.get("space_id") != space["space_id"]:
                continue
            if not _can_view_workflow(conn, r, viewer):
                continue
            if not label_set_readable(r.get("label_ids") or [], permitted):
                continue
            trigs = conn.execute(
                "select trigger_id, kind, cron_expr, timezone, event_pattern, enabled from workflow_trigger where workflow_id = %s",
                (r["workflow_id"],),
            ).fetchall()
            seen_labels.update(int(x) for x in (r.get("label_ids") or []))
            items.append(
                {
                    "workflow_id": r["workflow_id"],
                    "slug": r["slug"],
                    "name": r["name"],
                    "description": r["description"],
                    "scope": r["scope"],
                    "enabled": r["enabled"],
                    "write_policy": r["write_policy"],
                    "output_mode": r["output_mode"],
                    "triggers": trigs,
                    "link": f"/workflows/{r['workflow_id']}",
                }
            )
        if seen_labels:
            log_reads(
                conn,
                task,
                "workflows",
                [("list", sorted(seen_labels), {"kind": "passage", "title": "Workflows"})],
            )
        return {"workflows": items, "count": len(items), "label_ids": sorted(seen_labels)}


def _workflow_runs_for_task(task_id: str, workflow_id: str, limit: int, db: Database) -> dict:
    cap = max(1, min(limit, 50))
    with db.tx() as conn:
        task, space, _min_ep, permitted = _require_task_tool(conn, task_id, "workflows.runs")
        who = check_person(conn, task, space, "workflows.runs")
        alone = is_alone(conn, space)
        wf = conn.execute("select * from workflow_agent where workflow_id = %s", (workflow_id,)).fetchone()
        if not wf or not _can_view_workflow(conn, wf, who.principal_id):
            raise HTTPException(404, "unknown workflow")
        if wf["scope"] == "user" and not alone:
            raise HTTPException(403, NOT_PRIVATE)
        if wf["scope"] == "space" and not alone and wf.get("space_id") != space["space_id"]:
            raise HTTPException(403, NOT_PRIVATE)
        readable_labels = who.labels if alone else permitted
        if wf.get("label_ids") and not label_set_readable(wf["label_ids"], readable_labels):
            raise HTTPException(404, "unknown workflow")
        runs = conn.execute(
            """select run_id, trigger_kind, status, error, started_at, completed_at, task_id, label_ids
                   from workflow_run where workflow_id = %s order by started_at desc limit %s""",
            (workflow_id, cap),
        ).fetchall()
        out = []
        seen_labels: set[int] = {int(x) for x in (wf.get("label_ids") or [])}
        for r in runs:
            if r.get("label_ids") and not label_set_readable(r["label_ids"], readable_labels):
                continue
            seen_labels.update(int(x) for x in (r.get("label_ids") or []))
            out.append({k: v for k, v in r.items() if k != "label_ids"})
        if seen_labels:
            log_reads(
                conn,
                task,
                "workflows",
                [(f"{workflow_id}:runs", sorted(seen_labels), {"kind": "passage", "title": wf["name"]})],
            )
        return {
            "workflow_id": workflow_id,
            "name": wf["name"],
            "runs": out,
            "count": len(out),
            "label_ids": sorted(seen_labels),
        }


def _update_workflow_draft_for_task(
    task_id: str, workflow_id: str, body: WorkflowUpdateDraftIn, db: Database
) -> dict:
    with db.tx() as conn:
        task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "workflows.update_draft")
        who = check_person(conn, task, space, "workflows.update_draft")
        wf = conn.execute(
            "select * from workflow_agent where workflow_id = %s for update", (workflow_id,)
        ).fetchone()
        if not wf or wf["scope"] != "user" or wf.get("owner_principal_id") != who.principal_id:
            raise HTTPException(404, "draft workflow not found")
        if wf["enabled"]:
            raise HTTPException(409, "only disabled draft workflows can be edited directly by an agent")
        texts = [x for x in (body.name, body.description, body.instructions) if x]
        if texts and (hit := _scan_inline_dlp(conn, "\n".join(texts))):
            raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
        new_labels = sorted(
            set(wf.get("label_ids") or [])
            | set(_context_label_set(conn, task))
            | set(classify_text_to_label_ids(conn, texts))
        )
        if new_labels and not label_set_readable(new_labels, who.labels):
            raise HTTPException(403, "draft includes restricted information")
        conn.execute("select set_config('conclave.actor', %s, true)", (who.principal_id,))
        updated = conn.execute(
            """update workflow_agent
                   set name = coalesce(%s, name),
                       description = coalesce(%s, description),
                       instructions = coalesce(%s, instructions),
                       allowed_tools = coalesce(%s, allowed_tools),
                       write_policy = coalesce(%s, write_policy),
                       output_mode = coalesce(%s, output_mode),
                       label_ids = %s,
                       version = version + 1,
                       updated_at = now()
                   where workflow_id = %s returning *""",
            (
                body.name.strip() if body.name else None,
                body.description.strip() if body.description is not None else None,
                body.instructions.strip() if body.instructions else None,
                body.allowed_tools,
                body.write_policy,
                body.output_mode,
                new_labels,
                workflow_id,
            ),
        ).fetchone()
        trigs = None
        if body.triggers is not None:
            specs = _validate_triggers(body.triggers)
            trigs = _replace_triggers(conn, workflow_id, specs)
        return {
            "workflow_id": updated["workflow_id"],
            "name": updated["name"],
            "version": updated["version"],
            "enabled": updated["enabled"],
            "output_mode": updated["output_mode"],
            "write_policy": updated["write_policy"],
            **({"triggers": trigs} if trigs is not None else {}),
            "link": f"/workflows/{updated['workflow_id']}",
        }


def _instantiate_workflow_for_task(
    task_id: str, workflow_id: str, body: WorkflowInstantiateToolIn, db: Database
) -> dict:
    with db.tx() as conn:
        task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "workflows.instantiate")
        who = check_person(conn, task, space, "workflows.instantiate")
        tpl = conn.execute("select * from workflow_agent where workflow_id = %s", (workflow_id,)).fetchone()
        if not tpl or tpl["scope"] != "template" or not _can_view_workflow(conn, tpl, who.principal_id):
            raise HTTPException(404, "workflow template not found")
        trigs = conn.execute(
            "select kind, cron_expr, timezone, event_pattern, source_filter, match_rules, debounce_seconds, max_runs_per_hour, concurrency_mode, enabled from workflow_trigger where workflow_id = %s",
            (workflow_id,),
        ).fetchall()
        wf_in = WorkflowIn(
            actor=who.principal_id,
            name=(body.name or f"{tpl['name']} (draft)")[:120],
            description=tpl["description"],
            scope="user",
            instructions=tpl["instructions"],
            allowed_tools=list(tpl["allowed_tools"] or []),
            write_policy=tpl["write_policy"],
            output_mode=tpl["output_mode"],
            enabled=False,
            triggers=[TriggerSpecIn(**t) for t in trigs],
        )
        created = make_workflow(conn, wf_in, label_ids=_context_label_set(conn, task))
        return {
            "workflow_id": created["workflow_id"],
            "name": created["name"],
            "enabled": False,
            "link": f"/workflows/{created['workflow_id']}",
        }


def add_workflows_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/workflows")
    def list_workflows_for_task(task_id: str, scope: str = "all", _=AgentsOrCoreCaller) -> dict:
        return _list_workflows_for_task(task_id, scope, db)

    @router.get("/v1/tasks/{task_id}/workflows/{workflow_id}/runs")
    def workflow_runs_for_task(task_id: str, workflow_id: str, limit: int = 20, _=AgentsOrCoreCaller) -> dict:
        return _workflow_runs_for_task(task_id, workflow_id, limit, db)

    @router.post("/v1/tasks/{task_id}/workflows/{workflow_id}/update-draft")
    def update_workflow_draft_for_task(
        task_id: str, workflow_id: str, body: WorkflowUpdateDraftIn, _=AgentsOrCoreCaller
    ) -> dict:
        return _update_workflow_draft_for_task(task_id, workflow_id, body, db)

    @router.post("/v1/tasks/{task_id}/workflows/{workflow_id}/instantiate", status_code=201)
    def instantiate_workflow_for_task(
        task_id: str, workflow_id: str, body: WorkflowInstantiateToolIn, _=AgentsOrCoreCaller
    ) -> dict:
        return _instantiate_workflow_for_task(task_id, workflow_id, body, db)
