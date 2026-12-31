"""Multi-stage tool approval requests, decisions, and personal inbox aggregation."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.approvals.routes.decisions import add_decisions_routes
from session_svc.approvals.routes.inbox import add_inbox_routes
from session_svc.approvals.routes.requests import add_requests_routes


def build_approvals_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_requests_routes(router, db)
    add_decisions_routes(router, db)
    add_inbox_routes(router, db)
    return router
