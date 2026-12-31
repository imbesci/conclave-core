from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.memory.creation.placement import place_memory
from session_svc.memory.creation.saving import save_new_memory
from session_svc.memory.creation.wording import clean_wording
from session_svc.memory.room_events import announce_memory_change
from session_svc.memory.route_helpers import _enrich_memory_row, _require_memory_enabled
from session_svc.memory.schemas import UserMemoryCreateIn


def add_creating_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/memories", status_code=201)
    def create_user_memory(body: UserMemoryCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Human directly creates a personal, session, space, or division memory."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor, space_id=body.space_id)
            wording = clean_wording(body)
            placement = place_memory(conn, body, wording)
            memory = save_new_memory(conn, body, wording, placement)
            if body.scope == "space" and placement.space_id:
                announce_memory_change(
                    conn, placement.space_id, int(placement.epoch or 1), placement.label_ids
                )
            return {**_enrich_memory_row(conn, memory, body.actor), "created_by_name": actor["display_name"]}
