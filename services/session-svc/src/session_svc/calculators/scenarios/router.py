"""Scenario models API: versioned calculators stored as artifacts, templates, agent tools, and Excel export plans.

Each version is an `artifact` row (`kind = 'scenario'`, `render_mode = 'scenario'`) holding the normalised JSON
document in `inline_content`, plain-word summary chunks in `space_file_chunk` (so search and version diffs work),
and headline results in `meta`. All governance rules (space membership, private-room joined_epoch, live label checks,
monotonic taint on revisions, DLP scanning, and WORM audit logging) apply on every read and write.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.calculators.scenarios.routes.agent_create import add_agent_create_routes
from session_svc.calculators.scenarios.routes.agent_update import add_agent_update_routes
from session_svc.calculators.scenarios.routes.export import add_export_routes
from session_svc.calculators.scenarios.routes.room_calculators import add_room_calculators_routes
from session_svc.calculators.scenarios.routes.versions import add_versions_routes


def build_scenarios_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_room_calculators_routes(router, db)
    add_versions_routes(router, db)
    add_export_routes(router, db)
    add_agent_create_routes(router, db)
    add_agent_update_routes(router, db)
    return router
