from __future__ import annotations

import asyncio

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from session_svc.diagrams.live_stream.access import open_diagram
from session_svc.diagrams.live_stream.streaming import stream_diagram
from session_svc.diagrams.model import validation


def add_live_stream_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/diagrams/{diagram_id}/live-stream")
    async def diagram_live_stream(diagram_id: str, viewer: str, _=EdgeOrCoreCaller):
        """Per-viewer SSE stream for live multiplayer Excalidraw collaboration with strict C1/M19/L11 enforcement."""
        validation.validate_diagram_payload(diagram_id, viewer)
        diagram = await asyncio.to_thread(lambda: open_diagram(db, diagram_id, viewer))
        return StreamingResponse(
            stream_diagram(diagram),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
