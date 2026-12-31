"""Admin role grants, versioned platform configuration, runtime routing config, and MCP connector registry."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.config.platform.routes.connectors import add_connectors_routes
from session_svc.config.platform.routes.settings import add_settings_routes


def build_platform_config_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_settings_routes(router, db)
    add_connectors_routes(router, db)
    return router
