"""Collaborative Excalidraw diagrams API: versioned room artifacts, live co-editing SSE/ops, and agent tools.

Every saved diagram version is an `artifact` row (`kind = 'diagram'`, `render_mode = 'diagram'`) storing canonical
Excalidraw v2 JSON in `inline_content`, searchable plain-text summaries in `space_file_chunk`, and compact preview &
counts in `meta`. Shared authoritative live canvas state lives in PostgreSQL (`diagram_live_state`) so multi-pod
EKS replicas and agent `diagrams.read`/`diagrams.update` (`merge_live`) always observe consistent state.

All Conclave governance invariants apply on every read, live op, and write:
* Space membership, private-room `joined_epoch`, and live `viewer_permitted` label checks (C1, C2, M1, M2, M3).
* Monotonic parent + live-room taint (`label_ids`) on revisions + phase-1 `read_log` commit before edit validation.
* Fail-closed DLP scanning across raw input, canonical JSON, tombstones, and split elements (H1).
* WORM audit triggers via transaction-local `conclave.actor` and multi-pod PG `LISTEN/NOTIFY` delta broadcasts.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.diagrams.routes.agent_diagrams import add_agent_diagrams_routes
from session_svc.diagrams.routes.agent_updates import add_agent_updates_routes
from session_svc.diagrams.routes.live_ops import add_live_ops_routes
from session_svc.diagrams.routes.live_stream import add_live_stream_routes
from session_svc.diagrams.routes.room_diagrams import add_room_diagrams_routes
from session_svc.diagrams.routes.versions import add_versions_routes


def build_diagrams_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_room_diagrams_routes(router, db)
    add_versions_routes(router, db)
    add_live_ops_routes(router, db)
    add_live_stream_routes(router, db)
    add_agent_diagrams_routes(router, db)
    add_agent_updates_routes(router, db)
    return router
