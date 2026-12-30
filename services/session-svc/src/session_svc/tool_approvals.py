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
import os
from datetime import UTC, datetime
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
CURRENT_REQUEST_SCOPE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar("conclave_req_scope", default=None)
CURRENT_REQUEST_BODY: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar("conclave_req_body", default=None)
CURRENT_REQUEST_BODY_ERROR: contextvars.ContextVar[str] = contextvars.ContextVar("conclave_req_body_error", default="")
CURRENT_CONSUMED_APPROVALS: contextvars.ContextVar[set[str] | None] = contextvars.ContextVar(
    "conclave_consumed_approvals", default=None
)

# Canonical default approval mode for every built-in MCP and core platform tool.
TOOL_APPROVAL_DEFAULTS: dict[str, ApprovalMode] = {
    # ---- Rooms, People & Cross-Room Context ----
    "conclave.find_work": "none",
    "conclave.needs_me": "none",
    "conclave.save_draft": "none",
    "conclave.list_rooms": "none",
    "conclave.list_people": "none",
    "conclave.list_groups": "none",
    "conclave.list_channels": "none",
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
    # ---- Diagrams, Pages & Widgets ----
    "diagrams.list": "none",
    "diagrams.create": "none",
    "diagrams.read": "none",
    "diagrams.update": "none",
    "pages.list": "none",
    "pages.read": "none",
    "pages.publish": "none",
    "widgets.list": "none",
    "widgets.add": "none",
    "widgets.update": "none",
    # ---- Skills, Workflows & Playbooks ----
    "skills.list": "none",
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
    "notifications.list": "none",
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
    except Exception:  # noqa: BLE001
        # Fail closed (M8): never silently fall back to "none" if the override lookup errors.
        return {
            "tool": tool,
            "mode": "required",
            "updated_by": None,
            "reason": "fail-closed on override lookup error",
            "updated_at": None,
        }
    return dict(row) if row else None


def _coerce_query_value(val: str, expected: Any) -> Any:
    if isinstance(expected, bool):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    if isinstance(expected, int) and not isinstance(expected, bool):
        try:
            return int(val)
        except ValueError:
            return val
    if isinstance(expected, float):
        try:
            return float(val)
        except ValueError:
            return val
    return val


def _extract_actual_request_args_strict() -> tuple[dict[str, Any], str | None]:
    """Assemble actual arguments from path, query, and JSON body WITHOUT allowing later sources to overwrite path params (Pass 3 #4).

    Returns ``(args, error)`` — failing closed if any key appears across sources (or repeatedly in query) with conflicting values.
    """
    from urllib.parse import parse_qsl

    path_args: dict[str, Any] = {}
    query_args: dict[str, Any] = {}
    body_args: dict[str, Any] = {}

    scope = CURRENT_REQUEST_SCOPE.get()
    if isinstance(scope, dict):
        for k, v in (scope.get("path_params") or {}).items():
            ks = str(k)
            if ks != "task_id":
                path_args[ks] = v
        raw_qs = scope.get("query_string") or b""
        if raw_qs:
            qs_str = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)
            for k, v in parse_qsl(qs_str, keep_blank_values=True):
                if k == "call_id":
                    continue
                if k in query_args and query_args[k] != v:
                    return {}, f"conflicting repeated query parameter {k!r}"
                query_args[k] = v

    body = CURRENT_REQUEST_BODY.get()
    if isinstance(body, dict):
        for k, v in body.items():
            ks = str(k)
            if ks != "call_id":
                body_args[ks] = v

    def _same_param(a: Any, b: Any) -> bool:
        if a == b:
            return True
        if isinstance(a, str) and not isinstance(b, str):
            return _coerce_query_value(a, b) == b
        if isinstance(b, str) and not isinstance(a, str):
            return _coerce_query_value(b, a) == a
        return str(a) == str(b)

    # Check conflicts: path params can NEVER be shadowed/overridden by query or body, and query cannot conflict with body.
    for k, pv in path_args.items():
        if k in query_args and not _same_param(pv, query_args[k]):
            return {}, f"conflicting parameter {k!r} between path and query"
        if k in body_args and not _same_param(pv, body_args[k]):
            return {}, f"conflicting parameter {k!r} between path and body"
    for k, qv in query_args.items():
        if k in body_args and not _same_param(qv, body_args[k]):
            return {}, f"conflicting parameter {k!r} between query and body"

    merged: dict[str, Any] = {}
    merged.update(body_args)
    merged.update(query_args)
    # Path params always take strict precedence (and conflicts above were already rejected).
    merged.update(path_args)
    return merged, None


def _args_match_approved(tool: str, actual_args: dict[str, Any], approved_args: dict[str, Any]) -> bool:
    """Strictly check that the executing HTTP request's arguments match the approved tool arguments (H-7/Pass3-#8)."""
    from .config_common import canonical_tool_args

    approved_canon = canonical_tool_args(tool, approved_args)
    coerced_actual: dict[str, Any] = {}
    for k, v in actual_args.items():
        if isinstance(v, str) and k in approved_canon:
            coerced_actual[k] = _coerce_query_value(v, approved_canon[k])
        else:
            coerced_actual[k] = v
    actual_canon = canonical_tool_args(tool, coerced_actual)

    def _is_empty(val: Any) -> bool:
        return val is None or val == "" or val == [] or val == {}

    all_keys = set(approved_canon.keys()) | set(actual_canon.keys())
    for k in all_keys:
        if k == "call_id":
            continue
        av = approved_canon.get(k)
        rv = actual_canon.get(k)
        if av == rv:
            continue
        if _is_empty(av) and _is_empty(rv):
            continue
        return False
    return True


def approval_max_age_seconds() -> int:
    return max(60, int(os.environ.get("CONCLAVE_APPROVAL_MAX_AGE_SECONDS", "86400")))


def promoted_tool_approval_denial(conn, task: dict, tool: str) -> str | None:
    """Return a denial message when a non-maker tool has been promoted to ``required`` without a valid matching approval (H1/H-6/H-7/Pass3-#4,#6,#7).

    Strictly binds to ``X-Conclave-Approval-Id``, ``X-Conclave-Call-Id``, the row's ``args_digest``,
    the actual HTTP request arguments (rejecting cross-source key smuggling & unparseable/oversized bodies),
    enforces approval expiry, and atomically consumes each approval on first execution so it cannot be replayed.
    """
    if not requires_default_approval(conn, tool):
        return None
    approval_id = CURRENT_APPROVAL_ID.get().strip()
    call_id = CURRENT_CALL_ID.get().strip()
    if not approval_id:
        return f"{tool} requires approval before running"
    consumed_in_req = CURRENT_CONSUMED_APPROVALS.get()
    if consumed_in_req is not None and approval_id in consumed_in_req:
        return None
    body_err = CURRENT_REQUEST_BODY_ERROR.get()
    if body_err:
        return f"{tool} request body could not be verified against approval ({body_err})"

    row = conn.execute(
        """select approval_id, status, approver, args_digest, stages, summary, decided_at, created_at from approval
           where approval_id = %s and task_id = %s and tool = %s and status = 'approved'
           for update""",
        (approval_id, task["task_id"], tool),
    ).fetchone()
    if not row:
        return f"{tool} requires approval before running"
    summary = row.get("summary") if isinstance(row.get("summary"), dict) else {}
    if summary.get("auto_approved_unpromoted"):
        return f"{tool} requires human approval before running"
    # Pass 3 #6: Enforce approval expiry age limit (default 24h) and single-use consumption!
    ref_ts = row.get("decided_at") or row.get("created_at")
    if ref_ts is not None and (datetime.now(UTC) - ref_ts).total_seconds() > approval_max_age_seconds():
        return f"{tool} approval has expired"
    if summary.get("consumed_at"):
        return f"{tool} approval has already been used"
    stages = row.get("stages") or []
    if stages and any(s.get("status") != "approved" or not s.get("decided_by") for s in stages):
        return f"{tool} has unapproved approval stages"

    # H-7: Strictly verify call_id, args_digest, and actual executing request arguments against the approval row.
    from .approval_engine import _args_digest, call_digest
    from .config_common import canonical_tool_args

    approved_args = summary.get("args")
    if not isinstance(approved_args, dict):
        return f"{tool} approval is missing bound arguments"
    approved_call_id = str(summary.get("call_id") or "").strip()
    if approved_call_id != call_id:
        return f"{tool} approval call_id does not match this invocation"
    canon_approved = canonical_tool_args(tool, approved_args)
    expected_digest = call_digest(canon_approved, approved_call_id) if approved_call_id else _args_digest(canon_approved)
    if row.get("args_digest") != expected_digest:
        return f"{tool} approval digest does not match bound arguments"
    if CURRENT_REQUEST_SCOPE.get() is not None:
        actual_args, conflict_err = _extract_actual_request_args_strict()
        if conflict_err:
            return f"{tool} request rejected ({conflict_err})"
        if not _args_match_approved(tool, actual_args, approved_args):
            return f"{tool} request arguments do not match the approved call"

    # Atomically mark consumed inside the endpoint's DB transaction (rolls back cleanly if endpoint fails).
    conn.execute(
        """update approval
              set summary = coalesce(summary, '{}'::jsonb) || %s::jsonb
            where approval_id = %s""",
        (json.dumps({"consumed_at": datetime.now(UTC).isoformat()}), approval_id),
    )
    if consumed_in_req is not None:
        consumed_in_req.add(approval_id)
    return None


def require_promoted_tool_approval(conn, task: dict, tool: str) -> None:
    """Enforce approval server-side when a read/draft tool has been promoted to ``required`` (H1/H-6/H-7)."""
    denial = promoted_tool_approval_denial(conn, task, tool)
    if denial is not None:
        raise HTTPException(403, denial)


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
    # L-5: Include any default-registered tools omitted from division tool_catalog (e.g. digest.list, digest.mark).
    _EXTRA_SERVER_LABELS = {"digest": "Daily Digest"}
    for name, default_mode in TOOL_APPROVAL_DEFAULTS.items():
        if name in seen:
            continue
        seen.add(name)
        srv_id, leaf = name.split(".", 1)
        ov = overrides.get(name)
        eff_mode = ov["mode"] if ov else default_mode
        items.append(
            {
                "tool": name,
                "server_id": srv_id,
                "server_label": _EXTRA_SERVER_LABELS.get(srv_id, srv_id.replace("_", " ").capitalize()),
                "label": leaf.replace("_", " ").capitalize(),
                "description": manifest_desc.get(name, ""),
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
