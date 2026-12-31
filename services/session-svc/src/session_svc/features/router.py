"""Feature flag catalog, governance, instant kill switch, and Temporal-backed approval requests."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.features.routes.catalog import add_catalog_routes
from session_svc.features.routes.decisions import add_decisions_routes
from session_svc.features.routes.governance import add_governance_routes
from session_svc.features.routes.requests import add_requests_routes


def build_features_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_catalog_routes(router, db)
    add_governance_routes(router, db)
    add_requests_routes(router, db)
    add_decisions_routes(router, db)
    return router
