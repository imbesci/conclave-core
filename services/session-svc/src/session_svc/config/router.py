"""Everything an admin configures: roles, the platform, secrets, approval policies, divisions and playbooks."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.access.roles_router import build_access_roles_router
from session_svc.approvals.policy_router import build_approval_policy_router
from session_svc.config.platform.router import build_platform_config_router
from session_svc.config.secrets.router import build_secrets_router
from session_svc.spaces.divisions.router import build_divisions_playbooks_router


def build_config_router(db: Database) -> APIRouter:
    router = APIRouter()
    router.include_router(build_access_roles_router(db))
    router.include_router(build_platform_config_router(db))
    router.include_router(build_secrets_router(db))
    router.include_router(build_approval_policy_router(db))
    router.include_router(build_divisions_playbooks_router(db))
    return router
