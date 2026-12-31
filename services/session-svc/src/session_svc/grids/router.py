"""Data rooms and review grids: many files, the same questions of each, one cited answer per cell.

These are the endpoints people use. Any member who can see a grid may change it; only whoever made it may delete it.
Running the questions is in ``grid_runs``, checking answers in ``grid_checks``, and who sees what in ``grid_read``.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.grids.routes.cells import add_cells_routes
from session_svc.grids.routes.editing import add_editing_routes
from session_svc.grids.routes.managing import add_managing_routes


def build_grids_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_managing_routes(router, db)
    add_editing_routes(router, db)
    add_cells_routes(router, db)
    return router
