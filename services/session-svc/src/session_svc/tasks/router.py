"""Agent definitions, task creation, read-log taint tracking, label-set, and flow-checked delivery."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.tasks.routes.creating import add_creating_routes
from session_svc.tasks.routes.delivery import add_delivery_routes
from session_svc.tasks.routes.lifecycle import add_lifecycle_routes
from session_svc.tasks.routes.reading import add_reading_routes
from session_svc.tasks.routes.reads import add_reads_routes


def build_tasks_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_creating_routes(router, db)
    add_reading_routes(router, db)
    add_lifecycle_routes(router, db)
    add_reads_routes(router, db)
    add_delivery_routes(router, db)
    return router
