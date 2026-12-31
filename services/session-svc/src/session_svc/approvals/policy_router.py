from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.approvals.routes.policies import add_policies_routes
from session_svc.approvals.routes.tool_gate import add_tool_gate_routes


def build_approval_policy_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_policies_routes(router, db)
    add_tool_gate_routes(router, db)
    return router
