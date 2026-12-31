"""Autonomous Memory HTTP API router: Governance Hub CRUD, Pre-Flight Inspector,
Post-Run Transparency, Runtime Agent Tools, Live Sharing, and Governed Publications."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.memory.routes.browsing import add_browsing_routes
from session_svc.memory.routes.change_requests import add_change_requests_routes
from session_svc.memory.routes.creating import add_creating_routes
from session_svc.memory.routes.editing import add_editing_routes
from session_svc.memory.routes.extraction import add_extraction_routes
from session_svc.memory.routes.internal import add_internal_routes
from session_svc.memory.routes.lifecycle import add_lifecycle_routes
from session_svc.memory.routes.preflight import add_preflight_routes
from session_svc.memory.routes.sharing import add_sharing_routes
from session_svc.memory.routes.task_context import add_task_context_routes
from session_svc.memory.routes.task_updates import add_task_updates_routes


def build_memory_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_browsing_routes(router, db)
    add_creating_routes(router, db)
    add_editing_routes(router, db)
    add_lifecycle_routes(router, db)
    add_preflight_routes(router, db)
    add_task_context_routes(router, db)
    add_task_updates_routes(router, db)
    add_extraction_routes(router, db)
    add_sharing_routes(router, db)
    add_change_requests_routes(router, db)
    add_internal_routes(router, db)
    return router
