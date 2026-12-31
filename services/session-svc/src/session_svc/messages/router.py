"""Messages, thread feeds, flow-checked cross-room sharing, and core artifact registration/listing."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.messages.routes.artifacts import add_artifacts_routes
from session_svc.messages.routes.feed import add_feed_routes
from session_svc.messages.routes.sharing import add_sharing_routes


def build_messages_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_feed_routes(router, db)
    add_sharing_routes(router, db)
    add_artifacts_routes(router, db)
    return router
