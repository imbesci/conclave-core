from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller
from session_svc.platform_tools.making.carrying_out import carry_out
from session_svc.platform_tools.making.inputs import COPY, DRAFT, GRID, POST, START
from session_svc.platform_tools.making.proposals import reason_of
from session_svc.platform_tools.making.proposing import canonical


def build_platform_making_router(db: Database) -> APIRouter:
    router = APIRouter()

    def answer(task_id: str, tool: str, body: dict[str, Any]) -> dict:
        call_id = str(body.get("call_id") or "")
        if not 1 <= len(call_id) <= 200:
            raise HTTPException(422, "this tool needs a call_id")
        args = canonical(tool, body)
        with db.tx() as conn:
            try:
                return carry_out(conn, task_id, tool, args, call_id)
            except HTTPException as exc:
                raise HTTPException(exc.status_code, reason_of(exc)) from exc

    @router.post("/v1/tasks/{task_id}/conclave/start-session")
    def start_session_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, START, body)

    @router.post("/v1/tasks/{task_id}/conclave/copy-to-room")
    def copy_to_room_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, COPY, body)

    @router.post("/v1/tasks/{task_id}/conclave/create-grid")
    def create_grid_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, GRID, body)

    @router.post("/v1/tasks/{task_id}/conclave/post-to-room")
    def post_to_room_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, POST, body)

    @router.post("/v1/tasks/{task_id}/conclave/save-draft")
    def save_draft_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, DRAFT, body)

    return router
