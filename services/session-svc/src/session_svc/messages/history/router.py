"""Pinned room context (labeled memory) and IFC-safe multi-turn conversation history."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.messages.history.routes.pinned_memories import add_pinned_memories_routes
from session_svc.messages.history.routes.task_history import add_task_history_routes
from session_svc.messages.history.routes.task_memories import add_task_memories_routes


def build_memory_history_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_pinned_memories_routes(router, db)
    add_task_memories_routes(router, db)
    add_task_history_routes(router, db)
    return router
