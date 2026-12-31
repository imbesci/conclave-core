"""Tool approval mode registry and admin promote/unpromote API.

Every internal MCP and platform tool has a built-in default approval mode:
- ``"required"``: pauses the agent workflow in Temporal until a human approves (and stacks any matching approval rules).
- ``"none"``: runs immediately without a confirmation pause unless an explicit compliance/division/platform rule matches.

Platform and Compliance admins can promote any tool from ``"none"`` to ``"required"``, unpromote any tool from
``"required"`` to ``"none"``, or reset it back to its built-in default. Every change is audited in ``audit_event``.
"""

from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can_any, permission_scopes, require_permission
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.approvals.tool_approvals.modes import _validate_tool_name
from session_svc.approvals.tool_approvals.overrides import _apply_override_in_tx, list_tool_approval_modes
from session_svc.approvals.tool_approvals.schemas import ToolApprovalBatchIn, ToolApprovalSetIn


def build_tool_approvals_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/tool-approvals")
    def list_modes(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            allowed = can_any(conn, viewer, "policies.platform", "policies.compliance") or bool(
                permission_scopes(conn, viewer, "policies.division")
            )
            if not allowed:
                raise HTTPException(403, "you need permission to view tool approval modes")
            return list_tool_approval_modes(conn, viewer)

    @router.put("/v1/tool-approvals/{tool}")
    def set_mode(tool: str, body: ToolApprovalSetIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_permission(conn, body.actor, "policies.platform", "policies.compliance")
            valid = _validate_tool_name(conn, tool)
            return _apply_override_in_tx(
                conn, tool=valid, mode=body.mode, actor=body.actor, reason=body.reason
            )

    @router.delete("/v1/tool-approvals/{tool}")
    def reset_mode(tool: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_permission(conn, actor, "policies.platform", "policies.compliance")
            valid = _validate_tool_name(conn, tool)
            return _apply_override_in_tx(conn, tool=valid, mode="default", actor=actor)

    @router.post("/v1/tool-approvals/batch")
    def batch_set_modes(body: ToolApprovalBatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_permission(conn, body.actor, "policies.platform", "policies.compliance")
            results = []
            for ch in body.changes:
                valid = _validate_tool_name(conn, ch.tool)
                results.append(
                    _apply_override_in_tx(conn, tool=valid, mode=ch.mode, actor=body.actor, reason=ch.reason)
                )
            return {"updated": results, "count": len(results)}

    return router
