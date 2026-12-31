"""Declarative configuration control plane facade.

Domain logic and route handlers live in focused sibling modules:
- `config_common.py` — validation, RBAC role helpers, platform config lookup, tool policy checks
- `secrets_crypto.py` — AES-256-GCM encryption and write-only provider secret routes
- `approval_engine.py` — declarative multi-stage approval policy engine, simulator, and tool gate
- `permissions.py`, `access_roles_api.py` — what each permission allows, and the roles that hold them
- `platform_config_api.py` — versioned platform config, runtime routing, MCP connectors
- `divisions_playbooks_api.py` — divisions, admission policy dry-run/edit, and desk playbooks
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.access.roles_api import build_access_roles_router
from session_svc.approvals.policy_matching import evaluate_approval_policies
from session_svc.approvals.policy_router import build_approval_policy_router
from session_svc.approvals.stages import can_decide_approval_stage, ensure_approval_satisfies_stages
from session_svc.config.platform.router import build_platform_config_router
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.playbook_access import can_view_playbook
from session_svc.config.roles import _require_active, principal_roles
from session_svc.config.secrets.encryption import _secret_encryption_key
from session_svc.config.secrets.router import build_secrets_router
from session_svc.config.tool_arguments import canonical_tool_args
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.spaces.divisions.router import build_divisions_playbooks_router

__all__ = [
    "_require_active",
    "_secret_encryption_key",
    "build_config_router",
    "can_decide_approval_stage",
    "can_view_playbook",
    "canonical_tool_args",
    "check_tool_policy_allowed",
    "ensure_approval_satisfies_stages",
    "evaluate_approval_policies",
    "latest_platform_config",
    "principal_roles",
]


def build_config_router(db: Database) -> APIRouter:
    router = APIRouter()
    router.include_router(build_access_roles_router(db))
    router.include_router(build_platform_config_router(db))
    router.include_router(build_secrets_router(db))
    router.include_router(build_approval_policy_router(db))
    router.include_router(build_divisions_playbooks_router(db))
    return router
