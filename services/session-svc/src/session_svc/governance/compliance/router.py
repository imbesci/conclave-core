"""Compliance workflows: time-bounded wall-crossings, controlled declassification releases, and data lineage DAG."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.governance.compliance.routes.barriers import add_barriers_routes
from session_svc.governance.compliance.routes.lineage import add_lineage_routes
from session_svc.governance.compliance.routes.releases import add_releases_routes
from session_svc.governance.compliance.routes.wall_crossings import add_wall_crossings_routes


def build_compliance_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_wall_crossings_routes(router, db)
    add_releases_routes(router, db)
    add_lineage_routes(router, db)
    add_barriers_routes(router, db)
    return router
