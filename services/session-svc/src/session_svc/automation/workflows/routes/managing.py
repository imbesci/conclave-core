from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.access.viewer_access.rooms import require_active_principal, room_scope
from session_svc.agents.model_pool import require_enabled_model
from session_svc.automation.event_bus.dispatching import CLEAR_BATCH
from session_svc.automation.workflows.access import _can_manage_workflow, _can_view_workflow
from session_svc.automation.workflows.definitions import _hydrate_workflows, make_workflow
from session_svc.automation.workflows.schemas import (
    TriggerSpecIn,
    WorkflowIn,
    WorkflowInstantiateIn,
    WorkflowPatchIn,
)
from session_svc.automation.workflows.triggers import (
    _replace_triggers,
    _restart_schedules,
    _validate_triggers,
)
from session_svc.config.platform_settings import latest_platform_config
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.membership.acting_for import made_for_whom
from session_svc.spaces.membership.lookups import _ensure_personal_space
from session_svc.tasks.launches.queueing import cancel_runs


def add_managing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/workflows")
    def list_workflows(
        viewer: str,
        scope: str | None = None,
        space_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            clauses = ["true"]
            params: list[Any] = []
            if scope:
                clauses.append("scope = %s")
                params.append(scope)
            if space_id:
                clauses.append("space_id = %s")
                params.append(space_id)
            rows = conn.execute(
                f"select * from workflow_agent where {' and '.join(clauses)} order by scope, name",
                tuple(params),
            ).fetchall()
            visible = [r for r in rows if _can_view_workflow(conn, r, viewer)]
            return _hydrate_workflows(conn, visible, viewer=viewer)

    @router.post("/v1/workflows")
    def create_workflow(body: WorkflowIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            return make_workflow(conn, body)

    @router.patch("/v1/workflows/{workflow_id}")
    def patch_workflow(workflow_id: str, body: WorkflowPatchIn, _=EdgeOrCoreCaller) -> dict:
        trig_specs = _validate_triggers(body.triggers) if body.triggers is not None else None
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            wf = conn.execute(
                "select * from workflow_agent where workflow_id = %s for update", (workflow_id,)
            ).fetchone()
            if not wf:
                raise HTTPException(404, "unknown workflow")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "workflows", body.actor, space_id=wf.get("space_id")):
                raise HTTPException(403, "Autonomous workflows are disabled by feature flag policy.")
            if not _can_manage_workflow(conn, wf, body.actor):
                raise HTTPException(403, "not authorized to modify this workflow")
            if body.model_id is not None and body.model_id.strip() != wf["model_id"]:
                require_enabled_model(latest_platform_config(conn), body.model_id)
            eff_approver = body.approver_mode if body.approver_mode is not None else wf["approver_mode"]
            if wf["run_as"] == "space_service" and eff_approver == "owner":
                raise HTTPException(
                    400, "division workflows must use approver_mode 'division_admin' or 'space_member'"
                )
            still_draft = (
                wf["version"] == 1
                and not wf["enabled"]
                and not body.enabled
                and bool(made_for_whom(conn, "workflow", [workflow_id]))
            )
            from session_svc.governance.content_guard.checking import (
                check_text_dlp_global,
                classify_and_check_room_content,
            )

            next_name = body.name.strip() if body.name is not None else wf["name"]
            next_desc = body.description.strip() if body.description is not None else wf["description"]
            next_instr = body.instructions if body.instructions is not None else wf["instructions"]
            wf_texts = [next_name, next_desc, next_instr]
            extra_lids: list[int] = []
            if wf.get("space_id"):
                sp_row = conn.execute("select * from space where space_id = %s", (wf["space_id"],)).fetchone()
                if sp_row:
                    extra_lids = classify_and_check_room_content(
                        conn,
                        space=sp_row,
                        actor=body.actor,
                        texts=wf_texts,
                        existing_label_ids=wf.get("label_ids") or [],
                        epoch=int(sp_row["current_epoch"]),
                        enforce_actor=True,
                        enforce_epoch=True,
                        enforce_epoch_on_existing=False,
                        include_space_admission=(
                            sp_row["kind"] == "private" and bool(sp_row.get("admission"))
                        ),
                    )
            else:
                check_text_dlp_global(conn, texts=wf_texts, actor=body.actor)
            row = conn.execute(
                """
                update workflow_agent
                set name = coalesce(%s, name),
                    description = coalesce(%s, description),
                    instructions = coalesce(%s, instructions),
                    allowed_tools = coalesce(%s, allowed_tools),
                    write_policy = coalesce(%s, write_policy),
                    approver_mode = %s,
                    output_mode = coalesce(%s, output_mode),
                    model_id = coalesce(%s, model_id),
                    thinking_level = coalesce(%s, thinking_level),
                    token_budget = coalesce(%s, token_budget),
                    enabled = coalesce(%s, enabled),
                    label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                 from unnest(workflow_agent.label_ids || %s::int[]) as x),
                    version = version + %s,
                    updated_at = now()
                where workflow_id = %s
                returning *
                """,
                (
                    body.name.strip() if body.name is not None else None,
                    body.description.strip() if body.description is not None else None,
                    body.instructions,
                    body.allowed_tools,
                    body.write_policy,
                    eff_approver,
                    body.output_mode,
                    body.model_id.strip() if body.model_id is not None else None,
                    body.thinking_level,
                    body.token_budget,
                    body.enabled,
                    extra_lids,
                    0 if still_draft else 1,
                    workflow_id,
                ),
            ).fetchone()
            if body.enabled is False:
                cancel_runs(conn, group_key=f"workflow:{workflow_id}")
                conn.execute(
                    "update workflow_run set status = 'cancelled', completed_at = now() where workflow_id = %s and status in ('queued', 'running')",
                    (workflow_id,),
                )
                conn.execute(
                    f"update workflow_trigger set {CLEAR_BATCH} where workflow_id = %s and batch_due_at is not null",
                    (workflow_id,),
                )
            if trig_specs is not None:
                _replace_triggers(conn, workflow_id, trig_specs)
            elif body.enabled and not wf["enabled"]:
                _restart_schedules(conn, workflow_id)
            return _hydrate_workflows(conn, [row], viewer=body.actor)[0]

    @router.delete("/v1/workflows/{workflow_id}")
    def delete_workflow(workflow_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_active_principal(conn, actor)
            wf = conn.execute(
                "select * from workflow_agent where workflow_id = %s for update", (workflow_id,)
            ).fetchone()
            if not wf:
                raise HTTPException(404, "unknown workflow")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "workflows", actor, space_id=wf.get("space_id")):
                raise HTTPException(403, "Autonomous workflows are disabled by feature flag policy.")
            if not _can_manage_workflow(conn, wf, actor):
                raise HTTPException(403, "not authorized to delete this workflow")
            cancel_runs(conn, group_key=f"workflow:{workflow_id}")
            conn.execute("delete from workflow_agent where workflow_id = %s", (workflow_id,))
        return {"deleted": True, "workflow_id": workflow_id}

    @router.post("/v1/workflows/{workflow_id}/instantiate")
    def instantiate_workflow(workflow_id: str, body: WorkflowInstantiateIn, _=EdgeOrCoreCaller) -> dict:
        """1-click instantiate a reusable template workflow into a personal, room, or division workflow agent."""
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            tpl = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (workflow_id,)
            ).fetchone()
            if not tpl or tpl["scope"] != "template" or not _can_view_workflow(conn, tpl, body.actor):
                raise HTTPException(404, "unknown workflow template")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "workflows", body.actor, space_id=body.space_id):
                raise HTTPException(403, "Autonomous workflows are disabled by feature flag policy.")
            tpl_trigs = conn.execute(
                "select * from workflow_trigger where workflow_id = %s order by created_at", (workflow_id,)
            ).fetchall()

            owner_id: str | None = None
            div_id = body.division_id
            space_id = body.space_id
            run_as = "owner"
            approver_mode = body.approver_mode or "owner"
            write_policy = body.write_policy or tpl["write_policy"]

            if body.scope == "user":
                owner_id = body.actor
                div_id = None
                space_id = space_id or _ensure_personal_space(conn, body.actor)
                sp, _min_ep, _mine = room_scope(conn, space_id, body.actor)
                if sp["kind"] != "personal":
                    raise HTTPException(400, "user workflow must target your personal space")
                approver_mode = "owner"
            elif body.scope == "space":
                if not space_id:
                    raise HTTPException(400, "space_id is required")
                sp, _min_ep, _mine = room_scope(conn, space_id, body.actor)
                owner_id = body.actor
                div_id = sp.get("division_id")
                approver_mode = "owner"
            elif body.scope == "division":
                if not space_id:
                    raise HTTPException(400, "space_id is required")
                sp = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
                if not sp or sp["kind"] != "division":
                    raise HTTPException(400, "division workflow must target a division space")
                div_id = div_id or sp.get("division_id")
                if not div_id or sp.get("division_id") != div_id:
                    raise HTTPException(400, "space does not belong to specified division")
                require_permission(conn, body.actor, "automations.manage", division_id=div_id)
                run_as = "space_service"
                approver_mode = (
                    body.approver_mode
                    if body.approver_mode in ("division_admin", "space_member")
                    else "division_admin"
                )

            wid = new_id("wf")
            row = conn.execute(
                """
                insert into workflow_agent (
                  workflow_id, slug, name, description, scope, template_id, owner_principal_id, division_id,
                  space_id, run_as, instructions, allowed_tools, write_policy, approver_mode, output_mode,
                  model_id, thinking_level, token_budget, enabled, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s)
                returning *
                """,
                (
                    wid,
                    tpl["slug"],
                    (body.name or tpl["name"]).strip(),
                    tpl["description"],
                    body.scope,
                    tpl["workflow_id"],
                    owner_id,
                    div_id,
                    space_id,
                    run_as,
                    tpl["instructions"],
                    tpl["allowed_tools"],
                    write_policy,
                    approver_mode,
                    tpl["output_mode"],
                    tpl["model_id"],
                    tpl["thinking_level"],
                    tpl["token_budget"],
                    body.actor,
                ),
            ).fetchone()
            specs = _validate_triggers(
                [
                    TriggerSpecIn(
                        kind=t["kind"],
                        cron_expr=t["cron_expr"],
                        timezone=t["timezone"],
                        event_pattern=t["event_pattern"],
                        source_filter=t["source_filter"],
                        match_rules=t["match_rules"] or {},
                        debounce_seconds=t["debounce_seconds"],
                        max_runs_per_hour=t["max_runs_per_hour"],
                        concurrency_mode=t["concurrency_mode"],
                        enabled=t["enabled"],
                    )
                    for t in tpl_trigs
                ]
            )
            trigs = _replace_triggers(conn, wid, specs)
        return {**row, "triggers": trigs, "last_run": None}
