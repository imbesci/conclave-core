"""Reading, preferences, delivery channels and digests for ``session_svc.notify``."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_notifications_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
