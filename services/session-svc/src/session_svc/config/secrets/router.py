"""AES-256-GCM encryption/decryption and API router for write-only external provider secrets."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.config.secrets.routes.connector_secrets import add_connector_secrets_routes
from session_svc.config.secrets.routes.provider_secrets import add_provider_secrets_routes
from session_svc.config.secrets.routes.user_secrets import add_user_secrets_routes


def build_secrets_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_provider_secrets_routes(router, db)
    add_connector_secrets_routes(router, db)
    add_user_secrets_routes(router, db)
    return router
