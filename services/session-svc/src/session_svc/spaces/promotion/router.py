"""Governed same-room promotion of pre-join private-room items into the current epoch.

When a new person joins a private room, prior messages, files, grids, diagrams, calculators, and memories
stay behind the newcomer's ``joined_epoch`` boundary. Instead of forcing members to download and re-upload
files (which breaks provenance and risks stripping labels), an existing member who can see an item may
explicitly promote it into ``space.current_epoch``.

Security invariants:
* Private rooms only; the space row is locked ``FOR UPDATE`` before checking the current epoch so no one
  can join concurrently during the flow check (zero TOCTOU).
* Every promoted item undergoes full transitive label collection, compliance ``no_reshare`` checks,
  verification checks (for agent answers), and live deal/group content classification before being checked
  against ``space.current_epoch``'s ``permitted_label_ids``.
* Blocked promotions return a neutral 403 that never reveals which member, group, or deal caused the block.
* Every promotion writes an immutable WORM ``audit_event`` (``stream = 'room_promote'``) and preserves
  append-only ``grid_answer`` immutability by inserting promoted copies rather than updating answers.
"""

from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.spaces.promotion.promoting import promote_item_in_tx
from session_svc.spaces.promotion.schemas import PromoteIn


def build_promote_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/promote")
    def promote_item(space_id: str, body: PromoteIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Promote a pre-join item in a private room into the current epoch after full IFC flow-checking."""
        import psycopg

        for attempt in range(3):
            try:
                with db.tx() as conn:
                    return promote_item_in_tx(conn, space_id, body, db=db)
            except psycopg.errors.DeadlockDetected:
                if attempt == 2:
                    raise

    return router
