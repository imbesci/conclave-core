"""Approval-gated internal platform action tools (26 Makers).

Every tool here is registered in ``platform_tools.making.makers`` and executes through
``carry_out`` in ``platform_tools.making.carrying_out``. By default all 26 tools require human confirmation
via Temporal (``DEFAULT_REQUIRED_TOOLS`` in ``approvals.tool_approvals``); admins can unpromote any
tool to ``mode='none'`` (or re-promote it to ``mode='required'``) via
``PUT /v1/tool-approvals/{tool}``. Even when unpromoted, every IFC, DLP, barrier,
RBAC, membership, and Compliance ``approval_policy`` invariant still executes.
"""

from __future__ import annotations

import os
from typing import Any

from conclave_db import Database
from conclave_service import new_id
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller
from session_svc.platform_tools.actions.common import _edge_internal_post
from session_svc.platform_tools.actions.database import _use_database
from session_svc.platform_tools.actions.makers import register_platform_actions
from session_svc.platform_tools.making.carrying_out import _reply, carry_out, preflight_carry_out
from session_svc.platform_tools.making.proposals import reason_of
from session_svc.platform_tools.making.proposing import canonical, one_at_a_time
from session_svc.spaces.membership.lookups import _space


def answer(db: Database, task_id: str, tool: str, body: dict[str, Any]) -> dict:
    call_id = str(body.get("call_id") or "")
    if not 1 <= len(call_id) <= 200:
        raise HTTPException(422, "this tool needs a call_id")
    args = canonical(tool, body)
    with db.tx() as conn:
        try:
            return carry_out(conn, task_id, tool, args, call_id)
        except HTTPException as exc:
            raise HTTPException(exc.status_code, reason_of(exc)) from exc


def _act_file_source_import(task_id: str, source_id: str, body: dict[str, Any], db: Database) -> dict:
    if not os.environ.get("CONCLAVE_EDGE_URL", "").strip():
        return answer(db, task_id, "file_sources.import", {**body, "source_id": source_id})
    call_id = str(body.get("call_id") or "")
    if not 1 <= len(call_id) <= 200:
        raise HTTPException(422, "this tool needs a call_id")
    args = canonical("file_sources.import", {**body, "source_id": source_id})
    with db.tx() as conn:
        try:
            cached, ask, plan, ok_row = preflight_carry_out(
                conn, task_id, "file_sources.import", args, call_id
            )
            if cached is not None:
                return cached
            assert ask is not None and plan is not None
            space = _space(conn, plan["space_id"], for_update=False)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "target room is archived")
            person = ask.who.principal_id
            root_task_id = ask.task["root_task_id"]
            approval_id = ok_row["approval_id"] if ok_row else ""
            idem_key = f"{task_id}:{call_id}"
            existing_art = conn.execute(
                """select artifact_id, name from artifact
                       where space_id = %s and deleted_at is null
                         and meta->>'import_idempotency_key' = %s
                       order by created_at limit 1""",
                (space["space_id"], idem_key),
            ).fetchone()
            if existing_art:
                conn.execute(
                    """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id)
                           values (%s, %s, %s, %s, %s, %s, %s, 'artifact', %s)
                           on conflict do nothing""",
                    (
                        new_id("mad"),
                        "file_sources.import",
                        person,
                        task_id,
                        root_task_id,
                        call_id,
                        approval_id,
                        existing_art["artifact_id"],
                    ),
                )
                return _reply(
                    conn,
                    dict(ask.task),
                    "artifact",
                    existing_art["artifact_id"],
                    extra={
                        "artifact_id": existing_art["artifact_id"],
                        "name": existing_art["name"],
                        "space_id": space["space_id"],
                    },
                    elsewhere=(space["space_id"] != ask.task["space_id"]),
                )
            edge_payload = {
                "viewer": person,
                "at": plan["at"],
                "space_id": space["space_id"],
                "idempotency_key": idem_key,
            }
            edge_path = f"/internal/agent-ops/file-sources/{plan['source_id']}/import"
            task_snap = dict(ask.task)
        except HTTPException as exc:
            raise HTTPException(exc.status_code, reason_of(exc)) from exc
    edge_out = _edge_internal_post(edge_path, edge_payload)
    if not edge_out or not edge_out.get("artifact_id"):
        raise HTTPException(502, "edge file-source import did not return an artifact_id")
    artifact_id = str(edge_out["artifact_id"])
    with db.tx() as conn:
        one_at_a_time(conn, root_task_id)
        conn.execute(
            """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id)
                   values (%s, %s, %s, %s, %s, %s, %s, 'artifact', %s)
                   on conflict do nothing""",
            (
                new_id("mad"),
                "file_sources.import",
                person,
                task_id,
                root_task_id,
                call_id,
                approval_id,
                artifact_id,
            ),
        )
        return _reply(
            conn,
            task_snap,
            "artifact",
            artifact_id,
            extra=edge_out,
            elsewhere=(space["space_id"] != task_snap["space_id"]),
        )


def _add_room_actions(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/conclave/create-room")
    def act_create_room(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "conclave.create_room", body)

    @router.post("/v1/tasks/{task_id}/conclave/invite-member")
    def act_invite_member(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "conclave.invite_member", body)

    @router.post("/v1/tasks/{task_id}/conclave/fork-room")
    def act_fork_room(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "conclave.fork_room", body)

    @router.post("/v1/tasks/{task_id}/conclave/update-room")
    def act_update_room(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "conclave.update_room", body)

    @router.post("/v1/tasks/{task_id}/conclave/promote-item")
    def act_promote_item(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "conclave.promote_item", body)


def _add_grid_actions(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/add-columns")
    def act_grid_add_columns(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "grids.add_columns", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/add-files")
    def act_grid_add_files(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "grids.add_files", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/rerun")
    def act_grid_rerun(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "grids.rerun", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/stop")
    def act_grid_stop(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "grids.stop", {**body, "grid_id": grid_id})


def _add_monitor_actions(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/update")
    def act_mon_update(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "monitors.update", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/resume")
    def act_mon_resume(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "monitors.resume", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/check-now")
    def act_mon_check_now(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "monitors.check_now", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/follow")
    def act_mon_follow(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "monitors.follow", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/delete")
    def act_mon_delete(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "monitors.delete", {**body, "monitor_id": monitor_id})


def _add_calculator_and_workflow_actions(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/calculators/{calc_id}/propose-promotion")
    def act_calc_propose_promotion(
        task_id: str, calc_id: str, body: dict[str, Any], _=AgentsOrCoreCaller
    ) -> dict:
        return answer(db, task_id, "calculators.propose_promotion", {**body, "calc_id": calc_id})

    @router.post("/v1/tasks/{task_id}/workflows/{workflow_id}/run")
    def act_workflow_run(task_id: str, workflow_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "workflows.run", {**body, "workflow_id": workflow_id})


def _add_memory_and_review_actions(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/room-memories/pin")
    def act_memory_pin(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "memory.pin", body)

    @router.post("/v1/tasks/{task_id}/room-memories/{memory_id}/unpin")
    def act_memory_unpin(task_id: str, memory_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "memory.unpin", {**body, "memory_id": memory_id})

    @router.post("/v1/tasks/{task_id}/comments/add")
    def act_comment_add(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "comments.add", body)

    @router.post("/v1/tasks/{task_id}/comments/{comment_id}/resolve")
    def act_comment_resolve(
        task_id: str, comment_id: str, body: dict[str, Any], _=AgentsOrCoreCaller
    ) -> dict:
        return answer(db, task_id, "comments.resolve", {**body, "comment_id": comment_id})

    @router.post("/v1/tasks/{task_id}/reviews/apply-comments")
    def act_review_apply_comments(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "reviews.apply_comments", body)


def _add_file_and_request_actions(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/file-sources/{source_id}/import")
    def act_file_source_import(
        task_id: str, source_id: str, body: dict[str, Any], _=AgentsOrCoreCaller
    ) -> dict:
        return _act_file_source_import(task_id, source_id, body, db)

    @router.post("/v1/tasks/{task_id}/digest/{item_id}/mark")
    def act_digest_mark(task_id: str, item_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "digest.mark", {**body, "item_id": item_id})

    @router.post("/v1/tasks/{task_id}/notifications/manage")
    def act_notifications_manage(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "notifications.manage", body)

    @router.post("/v1/tasks/{task_id}/admin/propose-feature-request")
    def act_admin_propose_feature(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "admin.propose_feature_request", body)

    @router.post("/v1/tasks/{task_id}/compliance/propose-request")
    def act_compliance_propose(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(db, task_id, "compliance.propose_request", body)


def build_platform_actions_router(db: Database) -> APIRouter:
    _use_database(db)
    register_platform_actions()
    router = APIRouter()
    _add_room_actions(router, db)
    _add_grid_actions(router, db)
    _add_monitor_actions(router, db)
    _add_calculator_and_workflow_actions(router, db)
    _add_memory_and_review_actions(router, db)
    _add_file_and_request_actions(router, db)
    return router
