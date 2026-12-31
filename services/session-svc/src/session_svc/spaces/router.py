"""Spaces, personal sessions, epochs, room membership, and barrier-safe invite checks."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.spaces.routes.creating import add_creating_routes
from session_svc.spaces.routes.forking import add_forking_routes
from session_svc.spaces.routes.membership import add_membership_routes
from session_svc.spaces.routes.reading import add_reading_routes


def build_spaces_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_creating_routes(router, db)
    add_forking_routes(router, db)
    add_reading_routes(router, db)
    add_membership_routes(router, db)
    return router
