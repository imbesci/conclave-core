"""Calculator Library, Temporal Promotion Approval, and Agent Discovery/Execution HTTP APIs."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.calculators.library.routes.agent_calculators import add_agent_calculators_routes
from session_svc.calculators.library.routes.agent_runs import add_agent_runs_routes
from session_svc.calculators.library.routes.approval_policies import add_approval_policies_routes
from session_svc.calculators.library.routes.browsing import add_browsing_routes
from session_svc.calculators.library.routes.creating import add_creating_routes
from session_svc.calculators.library.routes.editing import add_editing_routes
from session_svc.calculators.library.routes.promotion_internal import add_promotion_internal_routes
from session_svc.calculators.library.routes.promotion_requests import add_promotion_requests_routes
from session_svc.calculators.library.routes.promotions import add_promotions_routes


def build_calculator_library_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_browsing_routes(router, db)
    add_creating_routes(router, db)
    add_approval_policies_routes(router, db)
    add_editing_routes(router, db)
    add_promotion_requests_routes(router, db)
    add_promotions_routes(router, db)
    add_promotion_internal_routes(router, db)
    add_agent_calculators_routes(router, db)
    add_agent_runs_routes(router, db)
    return router
