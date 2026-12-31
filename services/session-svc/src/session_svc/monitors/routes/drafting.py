from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.monitors.drafts import draft_out, own_draft, start_draft
from session_svc.monitors.schemas import DraftIn
from session_svc.monitors.store import viewer_in


def add_drafting_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/monitor-drafts", status_code=201)
    def draft(space_id: str, body: DraftIn, _=EdgeOrCoreCaller) -> dict:
        from session_svc.governance.content_guard.checking import classify_and_check_room_content

        with db.tx() as conn:
            scope, space = viewer_in(conn, space_id, body.requested_by)
            classify_and_check_room_content(
                conn,
                space=space,
                actor=body.requested_by,
                texts=[body.request],
                existing_label_ids=[],
                epoch=int(space["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                include_space_admission=True,
            )
            return draft_out(
                start_draft(
                    conn, space=space, scope=scope, request=body.request.strip(), message_id=body.message_id
                )
            )

    @router.get("/v1/spaces/{space_id}/monitor-drafts/{draft_id}")
    def read_draft(space_id: str, draft_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            scope, _space_row = viewer_in(conn, space_id, viewer)
            return draft_out(own_draft(conn, draft_id, scope, space_id))
