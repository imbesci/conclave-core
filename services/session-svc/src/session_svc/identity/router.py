"""Principals, groups, Entra ID atomic sync, and IdP/SCIM entitlement events."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.identity.routes.entitlements import add_entitlements_routes
from session_svc.identity.routes.entra_group_cache import add_entra_group_cache_routes
from session_svc.identity.routes.entra_sync import add_entra_sync_routes
from session_svc.identity.routes.principals import add_principals_routes


def build_principals_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_principals_routes(router, db)
    add_entra_sync_routes(router, db)
    add_entra_group_cache_routes(router, db)
    add_entitlements_routes(router, db)
    return router
