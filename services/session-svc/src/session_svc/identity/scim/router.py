"""Native SCIM 2.0 (RFC 7644) provisioning endpoints for Okta / Microsoft Entra + IdP drift reconciliation.

Every group membership change, barrier change, or user deactivation flows through the same atomic re-scoping
engine as ``/v1/entitlements/events``, so revocations cancel running tasks, remove access from private and
division spaces, and rotate epochs immediately (<1s).
"""

from __future__ import annotations

from collections.abc import Callable

from conclave_db import Database
from fastapi import APIRouter

from session_svc.identity.scim.routes.groups import add_groups_routes
from session_svc.identity.scim.routes.reconcile import add_reconcile_routes
from session_svc.identity.scim.routes.user_patch import add_user_patch_routes
from session_svc.identity.scim.routes.users import add_users_routes


def build_scim_router(
    db: Database,
    ensure_personal_space: Callable,
    rescope_principal: Callable,
) -> APIRouter:
    router = APIRouter()
    add_users_routes(router, db, ensure_personal_space, rescope_principal)
    add_user_patch_routes(router, db, rescope_principal)
    add_groups_routes(router, db, rescope_principal)
    add_reconcile_routes(router, db, ensure_personal_space, rescope_principal)
    return router
