"""Reading, preferences, delivery channels and the morning brief, for ``session_svc.notify``.

The people-facing routes; what makes a notification is in ``notify_events``, room read state in ``read_state``, sending in
``notify_delivery``, the brief in ``brief``, and Teams in ``chat_api``.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.notifications.routes.channels import add_channels_routes
from session_svc.notifications.routes.inbox import add_inbox_routes
from session_svc.notifications.routes.live_stream import add_live_stream_routes
from session_svc.notifications.routes.settings import add_settings_routes


def build_notifications_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_inbox_routes(router, db)
    add_live_stream_routes(router, db)
    add_settings_routes(router, db)
    add_channels_routes(router, db)
    return router
