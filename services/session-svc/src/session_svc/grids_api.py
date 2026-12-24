"""Data rooms and review grids: many files, the same questions of each, one cited answer per cell."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_grids_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
