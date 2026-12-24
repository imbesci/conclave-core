"""Document co-review: anchored comments, direct edits, tracked changes and live threads."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_reviews_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
