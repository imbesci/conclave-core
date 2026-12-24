"""Search across everything a person may see: messages, files, artifacts, memories, skills."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_search_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
