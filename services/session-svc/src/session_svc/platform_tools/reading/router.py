"""Read-only and private-draft internal platform tools for Conclave agents.

Every endpoint enforces active task + current epoch + tool policy checks, records IFC taint via ``read_log``,
respects shared-room reach intersection (never leaking private cross-room data into shared rooms), and verifies
granular RBAC permissions for admin/compliance operator tools.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.platform_tools.reading.routes.activity import add_activity_routes
from session_svc.platform_tools.reading.routes.administration import add_administration_routes
from session_svc.platform_tools.reading.routes.calculators import add_calculators_routes
from session_svc.platform_tools.reading.routes.checks import add_checks_routes
from session_svc.platform_tools.reading.routes.comparing import add_comparing_routes
from session_svc.platform_tools.reading.routes.compliance import add_compliance_routes
from session_svc.platform_tools.reading.routes.file_sources import add_file_sources_routes
from session_svc.platform_tools.reading.routes.groups import add_groups_routes
from session_svc.platform_tools.reading.routes.history import add_history_routes
from session_svc.platform_tools.reading.routes.invites_and_brief import add_invites_and_brief_routes
from session_svc.platform_tools.reading.routes.items import add_items_routes
from session_svc.platform_tools.reading.routes.monitors import add_monitors_routes
from session_svc.platform_tools.reading.routes.playbooks import add_playbooks_routes
from session_svc.platform_tools.reading.routes.rooms import add_rooms_routes
from session_svc.platform_tools.reading.routes.workflows import add_workflows_routes


def build_platform_read_tools_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_rooms_routes(router, db)
    add_items_routes(router, db)
    add_invites_and_brief_routes(router, db)
    add_groups_routes(router, db)
    add_activity_routes(router, db)
    add_history_routes(router, db)
    add_monitors_routes(router, db)
    add_calculators_routes(router, db)
    add_workflows_routes(router, db)
    add_playbooks_routes(router, db)
    add_comparing_routes(router, db)
    add_checks_routes(router, db)
    add_file_sources_routes(router, db)
    add_administration_routes(router, db)
    add_compliance_routes(router, db)
    return router
