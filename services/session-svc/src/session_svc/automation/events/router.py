"""The one stream of "something happened" that features react to.

Database triggers write ``domain_event`` for files, artifacts, messages, comments, approvals and finished tasks (see
migration 0018), so no code path can forget to. Events carry ids and labels, never content: a consumer re-reads what it
needs under its own permission checks. Data services report warehouse and document changes through ``POST /v1/events``.

What workflows react to is in the same stream (migration 0061): a finished workflow is one more kind, and what comes
from outside (a webhook, an event a running agent emits) is kind ``bus.external`` with a ``source_id`` other than
``internal`` and the sender's own type in ``bus_event_type``. Those rows do carry a payload, so ``drain`` leaves them
out unless it is asked for them, and only ``session_svc.event_bus`` asks.
"""

from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import ServiceCaller
from fastapi import APIRouter
from pydantic import BaseModel, Field

from session_svc.automation.events.emitting import emit
from session_svc.automation.events.settings import EXTERNAL_KINDS


class ExternalEvent(BaseModel):
    kind: str
    ref_id: str = Field(max_length=300)
    label_ids: list[int] = Field(default_factory=list, max_length=200)
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(default="", max_length=200)


class ExternalEvents(BaseModel):
    events: list[ExternalEvent] = Field(max_length=500)


def build_events_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/events", status_code=202)
    def record_external_events(body: ExternalEvents, _=ServiceCaller) -> dict:
        """Data services say which records or documents changed, so monitors can react. Unknown kinds are ignored."""
        taken = 0
        with db.tx() as conn:
            for e in body.events:
                if e.kind in EXTERNAL_KINDS and emit(
                    conn,
                    e.kind,
                    ref_id=e.ref_id,
                    label_ids=e.label_ids,
                    payload=e.payload,
                    idempotency_key=e.idempotency_key,
                ):
                    taken += 1
        return {"recorded": taken}

    return router
