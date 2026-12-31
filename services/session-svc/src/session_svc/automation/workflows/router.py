"""Autonomous Workflow Agents (user, space, division, template), persistent IFC-labeled state & run lifecycle."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.automation.workflows.routes.agent_state import add_agent_state_routes
from session_svc.automation.workflows.routes.managing import add_managing_routes
from session_svc.automation.workflows.routes.running import add_running_routes


def build_workflows_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_managing_routes(router, db)
    add_running_routes(router, db)
    add_agent_state_routes(router, db)
    return router
