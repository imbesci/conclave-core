from __future__ import annotations

import hmac
import os
from typing import Any

from conclave_service import require_caller_roles
from fastapi import Depends, Header, HTTPException
from pydantic import BaseModel, Field

from session_svc.config.roles import IS_COMPLIANCE_SQL

SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"


SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"


SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"


SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


CONCLAVE_EXT_SCHEMA = "urn:conclave:params:scim:schemas:extension:1.0:User"


_edge_or_core = require_caller_roles("edge:conclave-edge-api", "core:conclave-core")


def require_scim_or_core(
    authorization: str | None = Header(default=None),
    x_conclave_service: str | None = Header(default=None),
) -> Any:
    """Accept either a dedicated SCIM bearer token (CONCLAVE_SCIM_TOKEN) or edge/core service identity ONLY (never data/sandbox/agents)."""
    scim_token = os.environ.get("CONCLAVE_SCIM_TOKEN", "").strip()
    if scim_token and authorization and authorization.lower().startswith("bearer "):
        tok = authorization.split(" ", 1)[1].strip()
        if hmac.compare_digest(tok, scim_token):
            return {"name": "scim"}
    from conclave_service import _auth, require_service

    identity = require_service(authorization, x_conclave_service)
    if _auth.mode == "k8s":
        full = f"{identity.namespace}:{identity.name}"
        if full not in {"edge:conclave-edge-api", "core:conclave-core"}:
            raise HTTPException(403, f"service {full} is not authorized for SCIM routes")
    return identity


ScimCaller = Depends(require_scim_or_core)


_SCIM_PERSON = f"select principal.*, {IS_COMPLIANCE_SQL} as is_compliance from principal"


class ReconcilePrincipal(BaseModel):
    principal_id: str
    display_name: str
    barrier: str | None = None
    barriers: list[str] | None = None
    can_act: bool = True
    is_compliance: bool = False
    active: bool = True
    groups: list[str] = Field(default_factory=list)


class ReconcileIn(BaseModel):
    principals: list[ReconcilePrincipal]
