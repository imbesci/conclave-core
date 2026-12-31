"""Division management, division space admission preview/edit, and desk playbooks."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.spaces.divisions.routes.division_spaces import add_division_spaces_routes
from session_svc.spaces.divisions.routes.divisions import add_divisions_routes
from session_svc.spaces.divisions.routes.playbooks import add_playbooks_routes


def build_divisions_playbooks_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_divisions_routes(router, db)
    add_division_spaces_routes(router, db)
    add_playbooks_routes(router, db)
    return router
