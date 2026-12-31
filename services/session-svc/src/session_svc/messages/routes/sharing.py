from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.messages.schemas import ShareIn
from session_svc.messages.sharing import share_answer


def add_sharing_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/messages/{message_id}/share")
    def share_message(message_id: str, body: ShareIn, _=EdgeOrCoreCaller) -> dict:
        """Share an agent answer into another space if and only if its label set fits the destination's current epoch.

        * Restricted to ``kind == 'agent'`` (never approval cards, events, or task messages — C1).
        * Refuses re-sharing compliance-released copies outside their approved target room (M7).
        * When blocked, never names who or which source caused the block.
        """
        with db.tx() as conn:
            return share_answer(conn, message_id, body.shared_by, body.target_space_id)
