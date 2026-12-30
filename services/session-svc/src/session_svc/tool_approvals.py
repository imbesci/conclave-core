"""Tool approval mode registry and admin promote/unpromote API.

Every internal MCP and platform tool has a built-in default approval mode:
- ``"required"``: pauses the agent workflow in Temporal until a human approves (and stacks any matching approval rules).
- ``"none"``: runs immediately without a confirmation pause unless an explicit compliance/division/platform rule matches.

Platform and Compliance admins can promote any tool from ``"none"`` to ``"required"``, unpromote any tool from
``"required"`` to ``"none"``, or reset it back to its built-in default. Every change is audited in ``audit_event``.
"""

from __future__ import annotations

import contextvars
import json
from typing import Any, Literal

import psycopg
from conclave_contracts import server_of_tool
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .permissions import can_any, permission_scopes, require_permission
from .viewer_access import require_active_principal

ApprovalMode = Literal["required", "none"]

# Request-scoped approval/call-id headers forwarded by the agent harness so read/draft endpoints
# enforce promoted ("required") tool approval overrides even on direct calls (H1).
CURRENT_APPROVAL_ID: contextvars.ContextVar[str] = contextvars.ContextVar("conclave_approval_id", default="")
CURRENT_CALL_ID: contextvars.ContextVar[str] = contextvars.ContextVar("conclave_call_id", default="")

# Canonical default approval mode for every built-in MCP and core platform tool.
TOOL_APPROVAL_DEFAULTS: dict[str, ApprovalMode] = {
    # ---- Rooms, People & Cross-Room Context ----
    "conclave.find_work": "none",
    "conclave.needs_me": "none",
    "conclave.save_draft": "none",
    "conclave.list_rooms": "none",
    "conclave.list_people": "none",
    "conclave.read_item": "none",
    "conclave.check_invite": "none",
    "conclave.morning_brief": "none",
    "conclave.start_session": "required",
    "conclave.copy_to_room": "required",
    "conclave.create_grid": "required",
    "conclave.post_to_room": "required",
    "conclave.create_room": "required",
    "conclave.invite_member": "required",
    "conclave.fork_room": "required",
    "conclave.update_room": "required",
    "conclave.promote_item": "required",
    # ---- Room Files, Artifacts & History ----
    "room_files.search": "none",
    "room_files.read": "none",
    "artifacts.list": "none",
    "artifacts.read": "none",
    "artifacts.create": "none",
    "artifacts.revise": "none",
    "history.read": "none",
    # ---- Review Grids & Question Sets ----
    "grids.list": "none",
    "grids.read": "none",
    "grids.export_excel": "none",
    "grids.add_columns": "required",
    "grids.add_files": "required",
    "grids.rerun": "required",
    "grids.stop": "required",
    "question_sets.list": "none",
    "question_sets.save": "none",
    # ---- Monitors ----
    "monitors.list": "none",
    "monitors.create": "none",
    "monitors.pause": "none",
    "monitors.read": "none",
    "monitors.list_all": "none",
    "monitors.update": "required",
    "monitors.resume": "required",
    "monitors.check_now": "required",
    "monitors.follow": "required",
    "monitors.delete": "required",
    # ---- Calculators & Scenarios ----
    "scenarios.list": "none",
    "scenarios.run": "none",
    "scenarios.create": "none",
    "scenarios.read": "none",
    "scenarios.update": "none",
    "scenarios.export_excel": "none",
    "scenarios.templates": "none",
    "calculators.save_personal": "none",
    "calculators.propose_promotion": "required",
    # ---- Diagrams ----
    "diagrams.list": "none",
    "diagrams.create": "none",
    "diagrams.read": "none",
    "diagrams.update": "none",
    # ---- Skills, Workflows & Playbooks ----
    "skills.load": "none",
    "skills.update_draft": "none",
    "workflows.list": "none",
    "workflows.runs": "none",
    "workflows.update_draft": "none",
    "workflows.instantiate": "none",
    "workflows.run": "required",
    "playbooks.list": "none",
    "playbooks.diff": "none",
    "workflow_state.list": "none",
    "workflow_state.get": "none",
    "workflow_state.set": "none",
    "workflow_state.delete": "none",
    "events.emit": "none",
    # ---- Pinned Room Memory & Autonomous Memory ----
    "memory.read": "none",
    "memory.search": "none",
    "memory.remember": "none",
    "memory.update": "none",
    "memory.request_removal": "none",
    "memory.list": "none",
    "memory.pin": "required",
    "memory.unpin": "required",
    # ---- Co-Review, Comments & Diffs ----
    "diffs.compare_files": "none",
    "diffs.compare_artifacts": "none",
    "comments.list": "none",
    "comments.add": "required",
    "comments.resolve": "required",
    "reviews.apply_comments": "required",
    # ---- Verification & Sign-Off ----
    "verification.status": "none",
    "verification.check_answer": "none",
    "verification.check_workbook": "none",
    "signoff.status": "none",
    # ---- External File Sources ----
    "file_sources.list": "none",
    "file_sources.browse": "none",
    "file_sources.import": "required",
    # ---- Daily Digest, Briefs & Notifications ----
    "digest.publish": "none",
    "digest.feedback": "none",
    "digest.list": "none",
    "digest.mark": "required",
    "notifications.manage": "required",
    # ---- Outbound Actions & Firm Stores ----
    "store1.search": "none",
    "store1.get": "none",
    "store1.aggregate": "none",
    "store1.query": "none",
    "store1.export": "none",
    "docs.search": "none",
    "docs.read": "none",
    "docs.export": "none",
    "docs.publish": "required",
    "crm.search": "none",
    "crm.get": "none",
    "crm.create_note": "required",
    "actions.email_send": "required",
    "actions.teams_send": "required",
    # ---- Sandbox ----
    "sandbox.acquire": "none",
    "sandbox.load_data": "none",
    "sandbox.seed_from_parent": "none",
    "sandbox.copy_from_subagent": "none",
    "sandbox.exec": "none",
    "sandbox.python": "none",
    "sandbox.job_status": "none",
    "sandbox.write_file": "none",
    "sandbox.read_file": "none",
    "sandbox.list_files": "none",
    "sandbox.export": "none",
    "sandbox.snapshot": "none",
    "sandbox.office_slide_packs": "none",
    "sandbox.office_slide_pack_inspect": "none",
    "sandbox.office_inspect": "none",
    "sandbox.office_preview_slides": "none",
    "sandbox.office_export_html": "none",
    "sandbox.office_create": "none",
    "sandbox.office_mutate": "none",
    "sandbox.render_deliverable": "none",
    "sandbox.reset": "none",
    "sandbox.release": "none",
    # ---- Admin, Compliance & Platform Operations (RBAC-Gated) ----
    "admin.simulate_approval": "none",
    "admin.spend_summary": "none",
    "admin.runs_list": "none",
    "admin.model_quality": "none",
    "admin.features_status": "none",
    "admin.connectors_status": "none",
    "admin.propose_feature_request": "required",
    "compliance.audit_search": "none",
    "compliance.lineage": "none",
    "compliance.propose_request": "required",
}

# Platform tools that default to requiring approval (Temporal confirmation card).
DEFAULT_REQUIRED_TOOLS: frozenset[str] = frozenset(
    tool for tool, mode in TOOL_APPROVAL_DEFAULTS.items() if mode == "required"
)

# RBAC permissions required for admin/compliance operator tools (any listed permission grants access).
TOOL_REQUIRED_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "admin.simulate_approval": ("policies.platform", "policies.compliance", "policies.division"),
    "admin.spend_summary": ("spend.view",),
    "admin.runs_list": ("runs.manage",),
    "admin.model_quality": ("models.manage",),
    "admin.features_status": ("features.govern",),
    "admin.connectors_status": ("connectors.manage",),
    "admin.propose_feature_request": ("features.govern",),
    "compliance.audit_search": ("audit.view",),
    "compliance.lineage": ("audit.view",),
    "compliance.propose_request": ("barriers.manage", "approvals.compliance", "audit.view"),
}


def default_tool_approval_mode(tool: str) -> ApprovalMode:
    if tool in TOOL_APPROVAL_DEFAULTS:
        return TOOL_APPROVAL_DEFAULTS[tool]
    if tool.startswith("actions."):
        return "required"
    return "none"


def get_tool_approval_override(conn, tool: str) -> dict[str, Any] | None:
    try:
        row = conn.execute(
            "select tool, mode, updated_by, reason, updated_at from tool_approval_override where tool = %s",
            (tool,),
        ).fetchone()
    except psycopg.errors.UndefinedTable:
        # Handle narrow pre-migration unit fixtures only.
        return None
    except Exception:
        # Fail closed (M8): never silently fall back to "none" if the override lookup errors.
        return {
            "tool": tool,
            "mode": "required",
            "updated_by": None,
            "reason": "fail-closed on override lookup error",
            "updated_at": None,
        }
    return dict(row) if row else None


def require_promoted_tool_approval(conn, task: dict, tool: str) -> None:
    """Enforce approval server-side when a read/draft tool has been promoted to ``required`` (H1).

    For normal default-``none`` tools with no override this returns immediately. When promoted,
    the caller must present an approved approval row for ``(task_id, tool)`` via
    ``X-Conclave-Approval-Id`` (or matching ``X-Conclave-Call-Id``) decided by a human.
    """
    if not requires_default_approval(conn, tool):
        return
    approval_id = CURRENT_APPROVAL_ID.get().strip()
    call_id = CURRENT_CALL_ID.get().strip()
    if approval_id:
        row = conn.execute(
            """select approval_id, status, approver, stages, summary from approval
               where approval_id = %s and task_id = %s and tool = %s and status = 'approved'""",
            (approval_id, task["task_id"], tool),
        ).fetchone()
    elif call_id:
        row = conn.execute(
            """select approval_id, status, approver, stages, summary from approval
               where task_id = %s and tool = %s and status = 'approved'
               order by decided_at desc limit 1""",
            (task["task_id"], tool),
        ).fetchone()
    else:
        row = None
    if not row:
        raise HTTPException(403, f"{tool} requires approval before running")
    if (row.get("summary") or {}).get("auto_approved_unpromoted"):
        raise HTTPException(403, f"{tool} requires human approval before running")
    stages = row.get("stages") or []
    if stages and any(s.get("status") != "approved" or not s.get("decided_by") for s in stages):
        raise HTTPException(403, f"{tool} has unapproved approval stages")


def effective_tool_approval_mode(conn, tool: str) -> ApprovalMode:
    override = get_tool_approval_override(conn, tool)
    if override and override.get("mode") in ("required", "none"):
        return override["mode"]
    return default_tool_approval_mode(tool)


def requires_default_approval(conn, tool: str) -> bool:
    """True when ``tool`` requires human confirmation via Temporal (either by default or admin promotion)."""
    return effective_tool_approval_mode(conn, tool) == "required"


def _validate_tool_name(conn, tool: str) -> str:
    cleaned = tool.strip()
    try:
        server_of_tool(cleaned)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if cleaned in TOOL_APPROVAL_DEFAULTS:
        return cleaned
    from .tool_catalog import tool_catalog

    known = {t["name"] for s in tool_catalog(conn) for t in s["tools"]}
    if cleaned not in known:
        raise HTTPException(404, f"unknown tool {cleaned!r}")
    return cleaned


class ToolApprovalSetIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    mode: ApprovalMode
    reason: str = Field(default="", max_length=400)


class ToolApprovalBatchItem(BaseModel):
    tool: str = Field(min_length=3, max_length=120)
    mode: Literal["required", "none", "default"]
    reason: str = Field(default="", max_length=400)


class ToolApprovalBatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    changes: list[ToolApprovalBatchItem] = Field(min_length=1, max_length=100)


def _apply_override_in_tx(
    conn,
    *,
    tool: str,
    mode: Literal["required", "none", "default"],
    actor: str,
    reason: str = "",
) -> dict[str, Any]:
    default_mode = default_tool_approval_mode(tool)
    clean_reason = reason.replace("\x00", "").strip()[:400]
    conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
    if mode == "default" or mode == default_mode:
        existed = conn.execute(
            "delete from tool_approval_override where tool = %s returning mode",
            (tool,),
        ).fetchone()
        if existed:
            conn.execute(
                """insert into audit_event (stream, record_id, op, record)
                   values ('tool_approval', %s, 'reset', %s)""",
                (
                    tool,
                    json.dumps(
                        {
                            "actor": actor,
                            "tool": tool,
                            "previous_mode": existed["mode"],
                            "effective_mode": default_mode,
                            "reason": clean_reason,
                        }
                    ),
                ),
            )
        return {
            "tool": tool,
            "default_mode": default_mode,
            "override_mode": None,
            "effective_mode": default_mode,
            "overridden": False,
            "reason": "",
            "updated_by": None,
            "updated_at": None,
        }
    prev = get_tool_approval_override(conn, tool)
    prev_mode = prev["mode"] if prev else default_mode
    row = conn.execute(
        """insert into tool_approval_override (tool, mode, updated_by, reason, updated_at)
           values (%s, %s, %s, %s, now())
           on conflict (tool) do update
             set mode = excluded.mode,
                 updated_by = excluded.updated_by,
                 reason = excluded.reason,
                 updated_at = now()
           returning *""",
        (tool, mode, actor, clean_reason),
    ).fetchone()
    op = "promote" if mode == "required" else "unpromote"
    conn.execute(
        """insert into audit_event (stream, record_id, op, record)
           values ('tool_approval', %s, %s, %s)""",
        (
            tool,
            op,
            json.dumps(
                {
                    "actor": actor,
                    "tool": tool,
                    "previous_mode": prev_mode,
                    "effective_mode": mode,
                    "default_mode": default_mode,
                    "reason": clean_reason,
                }
            ),
        ),
    )
    return {
        "tool": tool,
        "default_mode": default_mode,
        "override_mode": row["mode"],
        "effective_mode": row["mode"],
        "overridden": True,
        "reason": row["reason"],
        "updated_by": row["updated_by"],
        "updated_at": row["updated_at"],
    }


def list_tool_approval_modes(conn, viewer: str) -> list[dict[str, Any]]:
    from .agent_tools_api import AGENT_TOOLS_MANIFEST
    from .tool_catalog import tool_catalog

    manifest_desc = {t["name"]: t.get("description", "") for t in AGENT_TOOLS_MANIFEST}
    overrides = {
        r["tool"]: dict(r)
        for r in conn.execute(
            "select tool, mode, updated_by, reason, updated_at from tool_approval_override"
        ).fetchall()
    }
    can_manage = can_any(conn, viewer, "policies.platform", "policies.compliance")
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for srv in tool_catalog(conn):
        for t in srv["tools"]:
            name = t["name"]
            if name in seen:
                continue
            seen.add(name)
            default_mode = default_tool_approval_mode(name)
            ov = overrides.get(name)
            eff_mode: ApprovalMode = ov["mode"] if ov else default_mode
            items.append(
                {
                    "tool": name,
                    "server_id": srv["server_id"],
                    "server_label": srv["label"],
                    "label": t["label"],
                    "description": manifest_desc.get(name, srv.get("about", "")),
                    "default_mode": default_mode,
                    "override_mode": ov["mode"] if ov else None,
                    "effective_mode": eff_mode,
                    "overridden": ov is not None,
                    "uses_temporal": eff_mode == "required",
                    "reason": ov["reason"] if ov else "",
                    "updated_by": ov["updated_by"] if ov else None,
                    "updated_at": ov["updated_at"] if ov else None,
                    "can_toggle": can_manage,
                    "required_permissions": list(TOOL_REQUIRED_PERMISSIONS.get(name, ())),
                }
            )
    return items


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
            return _apply_override_in_tx(conn, tool=valid, mode=body.mode, actor=body.actor, reason=body.reason)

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
