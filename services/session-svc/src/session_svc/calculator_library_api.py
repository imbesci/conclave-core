"""Calculator Library, Temporal Promotion Approval, and Agent Discovery/Execution HTTP APIs."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any, Literal

import psycopg
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import calculator_library as lib
from . import house_calculators as house
from . import scenario_model as sm
from . import scenario_words as words
from .calculator_library import require_active_human
from .config_api import check_tool_policy_allowed
from .features import is_feature_enabled
from .helpers import _principal
from .notify import notify
from .notify_events import principal_name, settle_calculator_promotion
from .permissions import can, permission_scopes, require_permission
from .room_files import active_task, log_reads
from .scenarios_api import (
    SCENARIO_KIND,
    _check_and_enrich_agent_sources,
    _insert_scenario_version,
    _require_active_task,
    _require_viewer_scenario,
    _require_viewer_space,
    _scan_doc_dlp,
    _serialize_results,
    _serialize_scenario,
    _visible_versions,
)
from .stage_approval import (
    WINDOW_OVER,
    CancelRequestIn,
    NotifyReminderIn,
    advance_stage_decision,
    window_over,
)
from .uploads import _division_upload_labels
from .viewer_access import room_scope

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


# ---------------------------------------------------------------- request models


class LibraryCalculatorCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, max_length=48)
    title: str | None = Field(default=None, max_length=160)
    description: str = Field(default="", max_length=1000)
    when_to_use: str = Field(default="", max_length=400)
    category: str = Field(default="Custom", max_length=60)
    tags: list[str] = Field(default_factory=list, max_length=12)
    document: dict[str, Any] | None = None
    from_calc_id: str | None = Field(default=None, max_length=120)
    from_scenario_id: str | None = Field(default=None, max_length=120)
    test_cases: list[dict[str, Any]] = Field(default_factory=list, max_length=lib.MAX_TEST_CASES)
    change_note: str = Field(default="Initial version", max_length=500)
    agent_discoverable: bool = False


class LibraryCalculatorPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, max_length=48)
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    when_to_use: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=60)
    tags: list[str] | None = Field(default=None, max_length=12)
    agent_discoverable: bool | None = None
    required_for: list[str] | None = Field(default=None, max_length=house.MAX_FIGURES)
    status: Literal["active", "deprecated", "archived"] | None = None


class LibraryCalculatorVersionIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    document: dict[str, Any]
    test_cases: list[dict[str, Any]] | None = Field(default=None, max_length=lib.MAX_TEST_CASES)
    change_note: str = Field(default="", max_length=500)
    slug: str | None = Field(default=None, max_length=48)
    when_to_use: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=60)
    tags: list[str] | None = Field(default=None, max_length=12)
    agent_discoverable: bool | None = None


class CalculatorValidateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    document: dict[str, Any]
    test_cases: list[dict[str, Any]] = Field(default_factory=list, max_length=lib.MAX_TEST_CASES)


class CalculatorInstantiateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    space_id: str = Field(min_length=1, max_length=120)
    title: str | None = Field(default=None, max_length=160)
    post_message: bool = True


class PromotionCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    request_kind: Literal["publish", "update", "enable_discovery"] = "publish"
    target_scope: Literal["space", "group", "division", "global"]
    target_space_id: str | None = Field(default=None, max_length=120)
    target_group_id: str | None = Field(default=None, max_length=120)
    target_division_id: str | None = Field(default=None, max_length=120)
    target_slug: str | None = Field(default=None, max_length=48)
    target_calc_id: str | None = Field(default=None, max_length=120)
    desired_agent_discoverable: bool = False
    # The figures agents must use this calculator for. Left out, a calculator that already has some keeps them.
    desired_required_for: list[str] | None = Field(default=None, max_length=house.MAX_FIGURES)
    when_to_use: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=60)
    tags: list[str] | None = Field(default=None, max_length=12)
    rationale: str = Field(default="", max_length=1000)


class PromotionDecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reason: str = Field(default="", max_length=1000)
    reviewed_sha256: str | None = Field(default=None, max_length=128)


PromotionCancelIn = CancelRequestIn
PromotionNotifyIn = NotifyReminderIn


class ApprovalPolicyStageIn(BaseModel):
    kind: Literal["role", "permission", "group", "user", "room_peer"]
    id: str = ""
    label: str = ""


class ApprovalPolicyPutIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    division_id: str | None = Field(default=None, max_length=120)
    stages: list[ApprovalPolicyStageIn] = Field(min_length=1, max_length=4)
    allow_self_approve: bool = False
    reminder_hours: int = Field(default=24, ge=1, le=720)
    ttl_hours: int = Field(default=168, ge=1, le=2160)


class AgentScenarioListIn(BaseModel):
    query: str = Field(default="", max_length=200)
    scope: Literal["all", "personal", "space", "group", "division", "global", "room"] = "all"
    include_room: bool = True


class AgentScenarioBatchItem(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    inputs: dict[str, Any] = Field(default_factory=dict)


class AgentScenarioRunIn(BaseModel):
    slug: str | None = Field(default=None, max_length=48)
    calc_id: str | None = Field(default=None, max_length=120)
    scenario_id: str | None = Field(default=None, max_length=120)
    inputs: dict[str, Any] = Field(default_factory=dict)
    batch: list[AgentScenarioBatchItem] | None = Field(default=None, max_length=lib.MAX_BATCH_RUNS)
    sources: dict[str, dict[str, Any]] = Field(default_factory=dict)
    include_working: bool = False


class AnswerCheckIn(BaseModel):
    text: str = Field(max_length=400_000)


# ---------------------------------------------------------------- serialization helpers


def _unique_personal_slug(conn, owner_id: str, desired: str, *, exclude_calc_id: str | None = None) -> str:
    base = lib.normalize_slug(desired)
    candidate = base
    suffix = 2
    while True:
        row = conn.execute(
            """
            select calc_id from calculator_def
            where scope = 'personal' and owner_id = %s and slug = %s and status <> 'archived'
            """,
            (owner_id, candidate),
        ).fetchone()
        if not row or (exclude_calc_id and row["calc_id"] == exclude_calc_id):
            return candidate
        tail = f"-{suffix}"
        candidate = f"{base[: 48 - len(tail)]}{tail}"
        suffix += 1


def _batch_scope_label_maps(conn, rows: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """M10: Pre-fetch division, group, and space display names in 3 tiny queries instead of N+1."""
    div_ids = sorted({str(r.get("division_id") or r.get("target_division_id")) for r in rows if r.get("division_id") or r.get("target_division_id")})
    grp_ids = sorted({str(r.get("group_id") or r.get("target_group_id")) for r in rows if r.get("group_id") or r.get("target_group_id")})
    sp_ids = sorted({str(r.get("space_id") or r.get("target_space_id")) for r in rows if r.get("space_id") or r.get("target_space_id")})
    divs = (
        {r["division_id"]: r["display_name"] for r in conn.execute("select division_id, display_name from division where division_id = any(%s::text[])", (div_ids,)).fetchall()}
        if div_ids
        else {}
    )
    grps = (
        {r["group_id"]: r["display_name"] for r in conn.execute("select group_id, display_name from acg_group where group_id = any(%s::text[])", (grp_ids,)).fetchall()}
        if grp_ids
        else {}
    )
    sps = (
        {r["space_id"]: r["name"] for r in conn.execute("select space_id, name from space where space_id = any(%s::text[])", (sp_ids,)).fetchall()}
        if sp_ids
        else {}
    )
    return {"divisions": divs, "groups": grps, "spaces": sps}


def _scope_label(conn, row: dict[str, Any], label_maps: dict[str, dict[str, str]] | None = None) -> str:
    scope = row.get("scope") or row.get("target_scope") or ""
    if scope == "personal":
        return "Personal (only you)"
    if scope == "global":
        return "Firm-wide"
    div_id = row.get("division_id") or row.get("target_division_id")
    if scope == "division" and div_id:
        if label_maps is not None:
            name = label_maps["divisions"].get(div_id)
            return f"Division: {name}" if name else f"Division: {div_id}"
        d = conn.execute("select display_name from division where division_id = %s", (div_id,)).fetchone()
        return f"Division: {d['display_name']}" if d else f"Division: {div_id}"
    grp_id = row.get("group_id") or row.get("target_group_id")
    if scope == "group" and grp_id:
        if label_maps is not None:
            name = label_maps["groups"].get(grp_id)
            return f"Group: {name}" if name else f"Group: {grp_id}"
        g = conn.execute("select display_name from acg_group where group_id = %s", (grp_id,)).fetchone()
        return f"Group: {g['display_name']}" if g else f"Group: {grp_id}"
    sp_id = row.get("space_id") or row.get("target_space_id")
    if scope == "space" and sp_id:
        if label_maps is not None:
            name = label_maps["spaces"].get(sp_id)
            return f"Space: {name}" if name else f"Space: {sp_id}"
        s = conn.execute("select name from space where space_id = %s", (sp_id,)).fetchone()
        return f"Space: {s['name']}" if s else f"Space: {sp_id}"
    return scope


def _promotion_viewer_access(conn, rd: dict[str, Any], viewer: str) -> tuple[bool, bool, bool, str | None]:
    """Return ``(can_view_meta, can_view_snapshot, can_decide, why_not)`` enforcing H2 strictly."""
    is_requester = rd.get("requested_by") == viewer
    status = rd.get("status")
    can_decide = False
    why_not: str | None = None
    if status == "pending":
        can_decide, why_not = lib.can_decide_promotion_stage(conn, rd, viewer)
    decided_by_me = any(s.get("decided_by") == viewer for s in (rd.get("stages") or []))

    # Scoped governance visibility (metadata only): division admins see their division; firmwide compliance/manage sees global or managed divisions.
    scope = rd.get("target_scope")
    div_id = rd.get("target_division_id")
    if scope == "space" and rd.get("target_space_id") and not div_id:
        sp = conn.execute("select division_id from space where space_id = %s", (rd["target_space_id"],)).fetchone()
        if sp:
            div_id = sp.get("division_id")
    is_scoped_gov = False
    if scope == "division" and div_id:
        is_scoped_gov = can(conn, viewer, "calculators.manage", division_id=div_id)
    elif scope == "global":
        is_scoped_gov = can(conn, viewer, "calculators.manage") or can(conn, viewer, "approvals.compliance")
    elif scope == "group":
        is_scoped_gov = can(conn, viewer, "calculators.manage")
    elif scope == "space" and div_id:
        is_scoped_gov = can(conn, viewer, "calculators.manage", division_id=div_id)

    can_view_meta = is_requester or can_decide or decided_by_me or is_scoped_gov
    # H2: Snapshot is NEVER visible on cancelled/declined/expired requests, and only to requester, active deciders, or past deciders on pending/approved/applied.
    live_or_applied = status in ("pending", "approved", "applied")
    can_view_snapshot = bool(
        rd.get("document_snapshot") is not None
        and live_or_applied
        and (is_requester or can_decide or decided_by_me)
    )
    return can_view_meta, can_view_snapshot, can_decide, why_not


def _expire(conn, row: dict[str, Any]) -> dict[str, Any]:
    request_id = row["request_id"]
    # H2: Redact snapshot on expiry.
    updated = conn.execute(
        """
        update calculator_promotion_request
        set status = 'expired',
            document_snapshot = null,
            test_cases_snapshot = null,
            decision_reason = 'Approval window expired',
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (request_id,),
    ).fetchone()
    settle_calculator_promotion(conn, request_id, "Ran out of time")
    notify(
        conn,
        [row["requested_by"]],
        kind="approval.decided",
        severity="info",
        title=f"Calculator promotion expired: {row['title']}",
        body="The approval window expired before all stages were decided.",
        link="/scenarios",
        dedupe_key=f"calc_promo_dec:{request_id}:expired",
        source={"calculator_promotion_id": request_id},
    )
    return updated


_PROMO_META_COLUMNS = """
    r.request_id, r.request_kind, r.source_calc_id, r.source_version,
    r.target_scope, r.target_space_id, r.target_group_id, r.target_division_id,
    r.target_slug, r.target_calc_id, r.desired_agent_discoverable,
    coalesce(r.desired_required_for, (select c.required_for from calculator_def c
      where c.calc_id = r.target_calc_id and r.desired_agent_discoverable), '{}') as desired_required_for,
    r.title, r.description, r.when_to_use, r.category, r.tags,
    r.document_sha256, r.test_results, r.rationale, r.requested_by,
    r.workflow_id, r.stages, r.current_stage, r.allow_self_approve,
    r.reminder_hours, r.ttl_hours, r.status, r.decision_reason,
    r.applied_calc_id, r.applied_version, r.applied_at,
    r.created_at, r.updated_at
"""


def _serialize_library_summary(
    conn,
    row: dict[str, Any],
    *,
    viewer: str,
    agents_flag_on: bool,
    authoring_flag_on: bool,
    pending_promo_by_calc: dict[str, dict[str, Any]] | None = None,
    label_maps: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    doc = row["document"] if isinstance(row["document"], dict) else json.loads(row["document"])
    can_manage = lib.can_manage_calculator(conn, row, viewer)
    is_personal = row["scope"] == "personal"
    pending_promo = (pending_promo_by_calc or {}).get(row["calc_id"])
    return {
        "calc_id": row["calc_id"],
        "slug": row["slug"],
        "scope": row["scope"],
        "scope_label": _scope_label(conn, row, label_maps),
        "owner_id": row.get("owner_id"),
        "space_id": row.get("space_id"),
        "group_id": row.get("group_id"),
        "division_id": row.get("division_id"),
        "title": row["title"],
        "description": row.get("description") or "",
        "when_to_use": row.get("when_to_use") or "",
        "category": row.get("category") or "Custom",
        "tags": list(row.get("tags") or []),
        "agent_discoverable": bool(row.get("agent_discoverable")),
        "required_for": list(row.get("required_for") or []),
        "effectively_agent_discoverable": bool(row.get("agent_discoverable")) and agents_flag_on and row["status"] == "active",
        "status": row["status"],
        "active_version": int(row["active_version"]),
        "is_builtin": bool(row.get("is_builtin")),
        "headline": row.get("headline") or [],
        "inputs_count": len(doc.get("inputs") or []),
        "formulas_count": len(doc.get("formulas") or []),
        "outputs_count": len(doc.get("outputs") or []),
        "test_cases_count": len(row.get("test_cases") or []),
        "has_periods": bool(doc.get("periods")),
        "has_sensitivity": bool(doc.get("sensitivity")),
        "can_manage": can_manage,
        "can_edit": is_personal and can_manage and authoring_flag_on,
        "can_promote": is_personal and can_manage and authoring_flag_on,
        "can_toggle_discoverable_directly": is_personal and can_manage,
        "pending_promotion": pending_promo,
        "created_by": row["created_by"],
        "updated_by": row["updated_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _serialize_library_detail(
    conn,
    calc: dict[str, Any],
    *,
    viewer: str,
) -> dict[str, Any]:
    agents_on = is_feature_enabled(conn, "calculators.agents", viewer)
    authoring_on = is_feature_enabled(conn, "calculators.user_authoring", viewer)
    ver_rows = conn.execute(
        """
        select * from calculator_def_version
        where calc_id = %s
        order by version desc
        """,
        (calc["calc_id"],),
    ).fetchall()
    active_ver = next((v for v in ver_rows if int(v["version"]) == int(calc["active_version"])), ver_rows[0] if ver_rows else None)
    if not active_ver:
        raise HTTPException(404, "calculator version not found")
    doc = active_ver["document"] if isinstance(active_ver["document"], dict) else json.loads(active_ver["document"])
    model = sm.load(doc)
    run = model.run()
    test_cases = list(active_ver.get("test_cases") or [])
    _tc, test_results = lib.validate_and_run_test_cases(model, test_cases)
    working = [
        {
            "name": f["name"],
            "label": f["label"],
            "per_period": bool(f.get("per_period")),
            "formula": f["formula"],
            "parts": words.in_words(model.trees[f["name"]]),
            "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
            "format": f["format"],
            "unit": f.get("unit", ""),
            "note": f.get("note", ""),
        }
        for f in doc["formulas"]
    ]
    promos = conn.execute(
        f"""
        select {_PROMO_META_COLUMNS}, p.display_name as requested_by_name
        from calculator_promotion_request r
        left join principal p on p.principal_id = r.requested_by
        where r.source_calc_id = %s or r.target_calc_id = %s or r.applied_calc_id = %s
        order by r.created_at desc
        limit 20
        """,
        (calc["calc_id"], calc["calc_id"], calc["calc_id"]),
    ).fetchall()
    visible_promos: list[dict[str, Any]] = []
    for pr in promos:
        prd = dict(pr)
        can_view, _can_snap, _can_dec, _why = _promotion_viewer_access(conn, prd, viewer)
        if can_view:
            enriched = _enrich_promotion(conn, prd, viewer=viewer, include_preview=False)
            # Low (detail leak): omit test_results on shared-calc summary promotion list for non-requesters.
            if prd.get("requested_by") != viewer:
                enriched.pop("test_results", None)
            visible_promos.append(enriched)
    summary = _serialize_library_summary(
        conn,
        {**calc, "document": doc, "headline": active_ver.get("headline") or [], "test_cases": test_cases},
        viewer=viewer,
        agents_flag_on=agents_on,
        authoring_flag_on=authoring_on,
    )
    return {
        **summary,
        "document": doc,
        "document_sha256": active_ver["document_sha256"],
        "order": model.order,
        "per_period": sorted(model.per_period),
        "results": _serialize_results(model, run),
        "working": working,
        "test_cases": test_cases,
        "test_results": test_results,
        "versions": [
            {
                "calc_version_id": v["calc_version_id"],
                "version": int(v["version"]),
                "document_sha256": v["document_sha256"],
                "headline": v.get("headline") or [],
                "change_note": v.get("change_note") or "",
                "approved_request_id": v.get("approved_request_id"),
                "created_by": v["created_by"],
                "created_at": v["created_at"],
            }
            for v in ver_rows
        ],
        "promotions": visible_promos,
    }


def _enrich_promotion(
    conn,
    row: dict[str, Any],
    *,
    viewer: str | None = None,
    include_preview: bool = False,
    label_maps: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    can_decide = False
    why_not = None
    if viewer and row.get("status") == "pending":
        can_decide, why_not = lib.can_decide_promotion_stage(conn, row, viewer)
    if row.get("desired_required_for") is None:
        # It named none, so it keeps those of the calculator it changes.
        live = conn.execute("select required_for from calculator_def where calc_id = %s", (row.get("target_calc_id"),)).fetchone()
        row = {**row, "desired_required_for": list((live or {}).get("required_for") or []) if row.get("desired_agent_discoverable") else []}
    out: dict[str, Any] = {
        **row,
        "target_scope_label": _scope_label(conn, row, label_maps),
        "can_decide": can_decide,
        **({"why_not": why_not} if why_not else {}),
    }
    if not include_preview or row.get("document_snapshot") is None:
        out.pop("document_snapshot", None)
        out.pop("test_cases_snapshot", None)
        return out

    doc = row["document_snapshot"] if isinstance(row["document_snapshot"], dict) else json.loads(row["document_snapshot"])
    model = sm.load(doc)
    run = model.run()
    old_doc: dict[str, Any] | None = None
    old_meta: dict[str, Any] | None = None
    if row.get("target_calc_id"):
        live_ver = conn.execute(
            """
            select c.title, c.description, c.when_to_use, c.category, c.tags, c.agent_discoverable, c.required_for,
                   v.document
            from calculator_def c
            join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
            where c.calc_id = %s
            """,
            (row["target_calc_id"],),
        ).fetchone()
        if live_ver:
            old_doc = live_ver["document"] if isinstance(live_ver["document"], dict) else json.loads(live_ver["document"])
            old_meta = {
                "title": live_ver["title"],
                "description": live_ver.get("description") or "",
                "when_to_use": live_ver.get("when_to_use") or "",
                "category": live_ver.get("category") or "Custom",
                "tags": list(live_ver.get("tags") or []),
                "agent_discoverable": bool(live_ver.get("agent_discoverable")),
                "required_for": list(live_ver.get("required_for") or []),
            }
    new_meta = {
        "title": row["title"],
        "description": row.get("description") or "",
        "when_to_use": row.get("when_to_use") or "",
        "category": row.get("category") or "Custom",
        "tags": list(row.get("tags") or []),
        "agent_discoverable": bool(row.get("desired_agent_discoverable")),
        "required_for": list(row.get("desired_required_for") or []),
    }
    out["results"] = _serialize_results(model, run)
    out["headline"] = words.headline(model)
    out["working"] = [
        {
            "name": f["name"],
            "label": f["label"],
            "formula": f["formula"],
            "per_period": bool(f.get("per_period")),
            "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
            "format": f["format"],
            "unit": f.get("unit", ""),
        }
        for f in doc["formulas"]
    ]
    out["diff"] = lib.summarize_calculator_diff(old_doc, doc, old_meta=old_meta, new_meta=new_meta)
    return out


def _visible_room_scenarios_for_task(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    min_ep: int,
    permitted: set[int],
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        select artifact_id, series_id, version, title, epoch, label_ids, inline_content, meta, created_at
        from artifact
        where space_id = %s and kind = %s and epoch >= %s and epoch <= %s and deleted_at is null
        order by series_id, version desc, created_at desc
        """,
        (space["space_id"], SCENARIO_KIND, min_ep, int(task["epoch"])),
    ).fetchall()
    latest: dict[str, dict[str, Any]] = {}
    for r in rows:
        if not label_set_readable(r["label_ids"], permitted):
            continue
        if r["series_id"] not in latest:
            latest[r["series_id"]] = dict(r)
    return sorted(latest.values(), key=lambda x: x["created_at"], reverse=True)


MAX_LISTED = 50
CITE_RUN = "Put the run_id in backticks beside each figure you take from this run, so that people can see how it was worked out."
_SEARCH_NOISE = frozenset(
    ["a", "an", "and", "any", "are", "as", "at", "by", "calc", "calculate", "calculation", "calculator", "calculators", "compute", "do", "find", "for", "from", "get", "how", "i", "in", "is", "it", "model", "of", "on", "or", "our", "the", "this", "to", "use", "we", "what", "which", "with", "work", "out"]
)


def _query_words(query: str) -> list[str]:
    said = [w for w in re.findall(r"[^\W_]+", query.casefold())]
    return [w for w in dict.fromkeys(said) if w not in _SEARCH_NOISE] or list(dict.fromkeys(said))


def _field_words(doc: dict[str, Any]) -> list[str]:
    return [f"{x['name']} {x['label']}" for part in ("outputs", "inputs") for x in doc.get(part) or []]


def _fit(wanted: list[str], names: list[str], rest: list[str]) -> float | None:
    """How well a calculator fits the words searched for, or None when it has fewer than half of them."""
    if not wanted:
        return 0.0

    def has(word: str, among: list[str]) -> bool:
        # The start of a word is enough either way round, so that "covenants" finds "covenant".
        return any(w.startswith(word) or (len(w) >= 3 and word.startswith(w)) for w in among)

    in_names = re.findall(r"[^\W_]+", " ".join(names).casefold())
    in_rest = re.findall(r"[^\W_]+", " ".join(str(r or "") for r in rest).casefold())
    points = [2.0 if has(w, in_names) else 1.0 if has(w, in_rest) else 0.0 for w in wanted]
    return sum(points) if sum(p > 0 for p in points) * 2 >= len(wanted) else None


def _compact_input_schema(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in doc.get("inputs") or []:
        entry: dict[str, Any] = {
            "name": i["name"],
            "label": i["label"],
            "type": i["type"],
            "default": i["default"],
        }
        if i.get("unit"):
            entry["unit"] = i["unit"]
        if i.get("per_period"):
            entry["per_period"] = True
        if i.get("options"):
            entry["options"] = i["options"]
        # Only a limit its author set. The ends of a slider say nothing about what the input can be.
        suggested = sm.suggested_ends(i)
        if i.get("min") is not None and "min" not in suggested:
            entry["min"] = i["min"]
        if i.get("max") is not None and "max" not in suggested:
            entry["max"] = i["max"]
        if i.get("note"):
            entry["note"] = i["note"]
        out.append(entry)
    return out


def _compact_output_schema(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": o["name"],
            "label": o["label"],
            "format": o["format"],
            **({"unit": o["unit"]} if o.get("unit") else {}),
            **({"note": o["note"]} if o.get("note") else {}),
        }
        for o in doc.get("outputs") or []
    ]


# ---------------------------------------------------------------- router


def build_calculator_library_router(db: Database) -> APIRouter:
    router = APIRouter()

    # -------------------------------------------------------------- human library CRUD

    @router.get("/v1/calculators")
    def list_library_calculators(
        viewer: str,
        scope: str | None = None,
        q: str | None = None,
        agent_discoverable: bool | None = None,
        include_archived: bool = False,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, viewer)
            lib.require_calculators_enabled(conn, viewer)
            lib.ensure_builtin_library_calculators(conn)
            v_divs = lib.viewer_divisions(conn, viewer, person)
            v_groups = set(groups_of(conn, viewer))
            v_space_mems = lib.viewer_space_memberships(conn, viewer)
            v_spaces = set(v_space_mems.keys())
            agents_on = is_feature_enabled(conn, "calculators.agents", viewer)
            authoring_on = is_feature_enabled(conn, "calculators.user_authoring", viewer)
            can_manage_any = can(conn, viewer, "calculators.manage")

            status_clause = "" if include_archived else "and c.status <> 'archived'"
            rows = conn.execute(
                f"""
                select c.*, v.document, v.document_sha256, v.test_cases, v.headline
                from calculator_def c
                join calculator_def_version v
                  on v.calc_id = c.calc_id and v.version = c.active_version
                where (
                  c.scope = 'global'
                  or (c.scope = 'personal' and c.owner_id = %(viewer)s)
                  or (c.scope = 'space' and c.space_id = any(%(spaces)s::text[]))
                  or (c.scope = 'division' and c.division_id = any(%(divs)s::text[]))
                  or (c.scope = 'group' and (c.group_id = any(%(groups)s::text[]) or %(manage_any)s))
                )
                {status_clause}
                order by
                  case c.scope when 'personal' then 0 when 'space' then 1 when 'group' then 2 when 'division' then 3 else 4 end,
                  c.updated_at desc
                limit 250
                """,
                {
                    "viewer": viewer,
                    "spaces": sorted(v_spaces),
                    "divs": sorted(v_divs),
                    "groups": sorted(v_groups),
                    "manage_any": can_manage_any,
                },
            ).fetchall()

            pending_rows = conn.execute(
                """
                select request_id, source_calc_id, target_calc_id, target_scope, target_slug, status, created_at
                from calculator_promotion_request
                where status = 'pending' and requested_by = %s
                order by created_at desc
                """,
                (viewer,),
            ).fetchall()
            pending_by_calc: dict[str, dict[str, Any]] = {}
            for pr in pending_rows:
                for cid in (pr["source_calc_id"], pr.get("target_calc_id")):
                    if cid and cid not in pending_by_calc:
                        pending_by_calc[cid] = dict(pr)

            filtered_rows: list[dict[str, Any]] = []
            needle = (q or "").strip().casefold()
            for r in rows:
                rd = dict(r)
                # M12: Respect private-room joined_epoch for space-scoped calculators.
                if rd["scope"] == "space":
                    info = v_space_mems.get(rd["space_id"])
                    if not info:
                        continue
                    sp_kind, joined_ep = info
                    if sp_kind == "private" and int(rd.get("created_epoch") or 0) < joined_ep:
                        continue
                if scope and scope != "all" and rd["scope"] != scope:
                    continue
                if agent_discoverable is not None and bool(rd["agent_discoverable"]) != agent_discoverable:
                    continue
                if needle:
                    hay = f"{rd['title']} {rd['slug']} {rd['description']} {rd['when_to_use']} {rd['category']} {' '.join(rd['tags'] or [])}".casefold()
                    if needle not in hay:
                        continue
                filtered_rows.append(rd)

            # M10: Batch scope label lookups (3 queries total instead of N+1).
            label_maps = _batch_scope_label_maps(conn, filtered_rows)
            items = [
                _serialize_library_summary(
                    conn,
                    rd,
                    viewer=viewer,
                    agents_flag_on=agents_on,
                    authoring_flag_on=authoring_on,
                    pending_promo_by_calc=pending_by_calc,
                    label_maps=label_maps,
                )
                for rd in filtered_rows
            ]

            # Include eligible divisions and groups so promotion UI knows valid target scopes.
            divisions = conn.execute(
                "select division_id, display_name as name from division where division_id = any(%s::text[]) order by display_name",
                (sorted(v_divs),),
            ).fetchall()
            groups = conn.execute(
                "select group_id, display_name from acg_group where group_id = any(%s::text[]) order by display_name",
                (sorted(v_groups),),
            ).fetchall()
            return {
                "calculators": items,
                "agents_enabled": agents_on,
                "user_authoring_enabled": authoring_on,
                "divisions": [dict(d) for d in divisions],
                "groups": [dict(g) for g in groups],
            }

    @router.get("/v1/calculators/targets")
    def list_calculator_targets(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """M10: Lightweight endpoint returning eligible promotion targets and feature flags without loading library docs."""
        with db.tx() as conn:
            person = require_active_human(conn, viewer)
            lib.require_calculators_enabled(conn, viewer)
            v_divs = lib.viewer_divisions(conn, viewer, person)
            v_groups = set(groups_of(conn, viewer))
            divisions = conn.execute(
                "select division_id, display_name as name from division where division_id = any(%s::text[]) order by display_name",
                (sorted(v_divs),),
            ).fetchall()
            groups = conn.execute(
                "select group_id, display_name from acg_group where group_id = any(%s::text[]) order by display_name",
                (sorted(v_groups),),
            ).fetchall()
            return {
                "agents_enabled": is_feature_enabled(conn, "calculators.agents", viewer),
                "user_authoring_enabled": is_feature_enabled(conn, "calculators.user_authoring", viewer),
                "divisions": [dict(d) for d in divisions],
                "groups": [dict(g) for g in groups],
            }

    @router.post("/v1/calculators/validate")
    def validate_calculator_draft(body: CalculatorValidateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Dry-run validation + plain-English workings + test-case evaluation for the visual builder."""
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor)
            raw_doc = lib.strip_room_provenance(body.document)
            try:
                doc, warnings = sm.normalise(raw_doc)
            except sm.ScenarioProblems as exc:
                return {"valid": False, "problems": exc.problems, "warnings": []}
            model = sm.load(doc)
            try:
                _tc, test_results = lib.validate_and_run_test_cases(model, body.test_cases)
            except HTTPException as exc:
                detail = exc.detail if isinstance(exc.detail, dict) else {"problems": [str(exc.detail)]}
                return {"valid": False, "problems": detail.get("problems") or [str(exc.detail)], "warnings": warnings}
            run = model.run()
            return {
                "valid": True,
                "problems": [],
                "warnings": warnings,
                "document": doc,
                "order": model.order,
                "per_period": sorted(model.per_period),
                "results": _serialize_results(model, run),
                "headline": words.headline(model),
                "working": [
                    {
                        "name": f["name"],
                        "label": f["label"],
                        "formula": f["formula"],
                        "per_period": bool(f.get("per_period")),
                        "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
                        "format": f["format"],
                        "unit": f.get("unit", ""),
                    }
                    for f in doc["formulas"]
                ],
                "test_results": test_results,
            }

    @router.post("/v1/calculators", status_code=201)
    def create_personal_calculator(body: LibraryCalculatorCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Create a new personal-only calculator (Layer 1: scope='personal', agent_discoverable=false)."""
        sources_given = sum(x is not None for x in (body.document, body.from_calc_id, body.from_scenario_id))
        if sources_given != 1:
            raise HTTPException(400, "provide exactly one of document, from_calc_id, or from_scenario_id")

        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor)
            lib.require_user_authoring_enabled(conn, body.actor)
            lib.ensure_builtin_library_calculators(conn)

            origin_calc_id: str | None = None
            raw_doc: dict[str, Any]
            inherited_tests: list[dict[str, Any]] = []
            inherited_when = ""
            inherited_cat = body.category
            inherited_tags = list(body.tags)
            carried_labels: list[int] = []

            if body.document is not None:
                raw_doc = lib.strip_room_provenance(body.document)
            elif body.from_calc_id:
                src = conn.execute(
                    """
                    select c.*, v.document, v.test_cases
                    from calculator_def c
                    join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
                    where c.calc_id = %s and c.status <> 'archived'
                    """,
                    (body.from_calc_id,),
                ).fetchone()
                if not src or not lib.can_read_calculator(
                    conn,
                    dict(src),
                    body.actor,
                    v_divs=lib.viewer_divisions(conn, body.actor, person),
                    v_space_memberships=lib.viewer_space_memberships(conn, body.actor),
                ):
                    raise HTTPException(404, "source calculator not found")
                origin_calc_id = src["calc_id"]
                carried_labels = sorted(set(src.get("label_ids") or []))
                raw_doc = lib.strip_room_provenance(
                    src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
                )
                inherited_tests = list(src.get("test_cases") or [])
                inherited_when = src.get("when_to_use") or ""
                if body.category == "Custom" and src.get("category"):
                    inherited_cat = src["category"]
                if not inherited_tags and src.get("tags"):
                    inherited_tags = list(src["tags"])
            else:
                sp, _mem, art, _mine = _require_viewer_scenario(conn, body.from_scenario_id or "", body.actor)
                lib.require_calculators_enabled(conn, body.actor, space_id=sp["space_id"])
                lib.require_user_authoring_enabled(conn, body.actor, space_id=sp["space_id"])
                # M3: Preserve IFC label_ids from room calculators copied into the library so labels can never be laundered!
                carried_labels = sorted(set(art.get("label_ids") or []))
                raw_doc = lib.strip_room_provenance(json.loads(art["inline_content"]))

            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            if body.description and body.description.strip():
                raw_doc["description"] = body.description.strip()

            try:
                doc, warnings = sm.normalise(raw_doc, saved=body.document is None)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

            model = sm.load(doc)
            tests_in = body.test_cases if body.test_cases else inherited_tests
            norm_tests, _test_results = lib.validate_and_run_test_cases(model, tests_in)

            clean_title = lib.clean_single_line(doc["title"], 160)
            clean_desc = doc.get("description", "")
            clean_when = lib.clean_single_line(body.when_to_use or inherited_when, 400)
            clean_cat = lib.clean_single_line(inherited_cat, 60) or "Custom"
            tags = lib.clean_tags(inherited_tags)
            change_note = lib.clean_single_line(body.change_note, 500) or "Initial version"

            _scan_doc_dlp(conn, doc, clean_title, clean_desc, clean_when, change_note)
            from .content_guard import classify_text_to_label_ids, extract_text_values

            calc_dlp_lids = classify_text_to_label_ids(
                conn, [*extract_text_values(doc), clean_title, clean_desc, clean_when, clean_cat, change_note, *tags]
            )
            if calc_dlp_lids:
                if not label_set_readable(calc_dlp_lids, viewer_permitted(conn, body.actor)):
                    raise HTTPException(403, "This content is restricted and cannot be saved here.")
                carried_labels = sorted(set(carried_labels) | set(calc_dlp_lids))

            desired_slug = body.slug.strip() if body.slug and body.slug.strip() else lib.slugify_title(clean_title)
            _raw, sha = lib.document_digest(doc)
            hl = words.headline(model)
            calc_id = new_id("clc")
            # Labelled copies stay non-discoverable by default unless explicitly opted in (and always carry their labels).
            initial_disc = bool(body.agent_discoverable) if not carried_labels else False

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            calc_row = None
            for attempt in range(5):
                slug = _unique_personal_slug(
                    conn, body.actor, desired_slug if attempt == 0 else f"{desired_slug[:40]}-{attempt + 1}"
                )
                try:
                    with conn.transaction():
                        calc_row = conn.execute(
                            """
                            insert into calculator_def (
                              calc_id, slug, scope, owner_id, label_ids, title, description, when_to_use, category, tags,
                              agent_discoverable, status, active_version, origin_calc_id, is_builtin, created_by, updated_by
                            )
                            values (%s, %s, 'personal', %s, %s, %s, %s, %s, %s, %s, %s, 'active', 1, %s, false, %s, %s)
                            returning *
                            """,
                            (
                                calc_id,
                                slug,
                                body.actor,
                                carried_labels,
                                clean_title,
                                clean_desc,
                                clean_when,
                                clean_cat,
                                tags,
                                initial_disc,
                                origin_calc_id,
                                body.actor,
                                body.actor,
                            ),
                        ).fetchone()
                        conn.execute(
                            """
                            insert into calculator_def_version (
                              calc_version_id, calc_id, version, document, document_sha256,
                              test_cases, headline, change_note, created_by
                            )
                            values (%s, %s, 1, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s)
                            """,
                            (
                                new_id("clv"),
                                calc_id,
                                json.dumps(doc),
                                sha,
                                json.dumps(norm_tests),
                                json.dumps(hl),
                                change_note,
                                body.actor,
                            ),
                        )
                    break
                except psycopg.errors.UniqueViolation:
                    if attempt == 4:
                        raise HTTPException(409, f"slug '{desired_slug}' is already taken") from None
            return {**_serialize_library_detail(conn, dict(calc_row), viewer=body.actor), "warnings": warnings}

    @router.get("/v1/calculators/approval-policies")
    def list_approval_policies(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            lib.require_calculators_enabled(conn, viewer)
            # Low: Restrict approval policy listing to principals with calculator/policy governance permissions.
            scopes = (
                permission_scopes(conn, viewer, "calculators.manage")
                | permission_scopes(conn, viewer, "calculators.approve")
                | permission_scopes(conn, viewer, "policies.platform")
            )
            if not scopes:
                raise HTTPException(403, "not authorized to view calculator approval policies")
            rows = conn.execute(
                "select * from calculator_approval_policy order by target_scope, division_id nulls first"
            ).fetchall()
            if "*" in scopes:
                return [dict(r) for r in rows]
            return [
                dict(r)
                for r in rows
                if r["division_id"] is None or r["division_id"] in scopes
            ]

    @router.put("/v1/calculators/approval-policies/{target_scope}")
    def update_approval_policy(
        target_scope: Literal["space", "group", "division", "global"],
        body: ApprovalPolicyPutIn,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor)
            if body.division_id and target_scope != "division":
                raise HTTPException(400, "division_id override is only valid for target_scope='division'")
            if body.division_id and not conn.execute(
                "select 1 from division where division_id = %s", (body.division_id,)
            ).fetchone():
                raise HTTPException(404, "unknown division_id")
            require_permission(
                conn,
                body.actor,
                "calculators.manage",
                "policies.platform",
                division_id=body.division_id,
            )
            try:
                stages = lib.validate_promotion_stages(conn, [s.model_dump() for s in body.stages])
            except (ValueError, TypeError) as exc:
                raise HTTPException(400, str(exc)) from exc

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            existing = conn.execute(
                """
                select policy_id from calculator_approval_policy
                where target_scope = %s and division_id is not distinct from %s
                """,
                (target_scope, body.division_id),
            ).fetchone()
            if existing:
                row = conn.execute(
                    """
                    update calculator_approval_policy
                    set stages = %s::jsonb, allow_self_approve = %s, reminder_hours = %s, ttl_hours = %s,
                        updated_by = %s, updated_at = now()
                    where policy_id = %s
                    returning *
                    """,
                    (
                        json.dumps(stages),
                        body.allow_self_approve,
                        body.reminder_hours,
                        body.ttl_hours,
                        body.actor,
                        existing["policy_id"],
                    ),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    insert into calculator_approval_policy
                      (policy_id, target_scope, division_id, stages, allow_self_approve, reminder_hours, ttl_hours, updated_by)
                    values (%s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                    returning *
                    """,
                    (
                        new_id("cap"),
                        target_scope,
                        body.division_id,
                        json.dumps(stages),
                        body.allow_self_approve,
                        body.reminder_hours,
                        body.ttl_hours,
                        body.actor,
                    ),
                ).fetchone()
            return dict(row)

    @router.get("/v1/calculators/{calc_id}")
    def get_library_calculator(calc_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, viewer)
            lib.require_calculators_enabled(conn, viewer)
            lib.ensure_builtin_library_calculators(conn)
            calc = conn.execute("select * from calculator_def where calc_id = %s", (calc_id,)).fetchone()
            if not calc or not lib.can_read_calculator(
                conn,
                dict(calc),
                viewer,
                v_divs=lib.viewer_divisions(conn, viewer, person),
                v_space_memberships=lib.viewer_space_memberships(conn, viewer),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] == "space" and calc.get("space_id"):
                lib.require_calculators_enabled(conn, viewer, space_id=calc["space_id"])
            return _serialize_library_detail(conn, dict(calc), viewer=viewer)

    @router.patch("/v1/calculators/{calc_id}")
    def patch_library_calculator(
        calc_id: str, body: LibraryCalculatorPatchIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor)
            calc = conn.execute("select * from calculator_def where calc_id = %s for update", (calc_id,)).fetchone()
            if not calc or not lib.can_read_calculator(
                conn,
                dict(calc),
                body.actor,
                v_divs=lib.viewer_divisions(conn, body.actor, person),
                v_space_memberships=lib.viewer_space_memberships(conn, body.actor),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] == "space" and calc.get("space_id"):
                lib.require_calculators_enabled(conn, body.actor, space_id=calc["space_id"])
            if not lib.can_manage_calculator(conn, dict(calc), body.actor):
                raise HTTPException(403, "not authorized to modify this calculator")

            is_personal = calc["scope"] == "personal"

            # Layer 2 & 3 security invariant:
            # - On personal calculators, the owner can freely toggle `agent_discoverable` on/off.
            # - On promoted/shared calculators, turning `agent_discoverable` OFF is instant (safety brake),
            #   while turning it ON must go through the Temporal promotion approval flow!
            if not is_personal and body.agent_discoverable is True and not calc["agent_discoverable"]:
                raise HTTPException(
                    409,
                    "Enabling agent discovery on a shared calculator requires approval. Submit a promotion request with request_kind='enable_discovery'.",
                )

            # M1: Freeze agent-facing metadata on discoverable shared calculators so approved prompt text
            # (`title`, `description`, `when_to_use`, `category`, `tags`) cannot be silently altered post-approval!
            if not is_personal and bool(calc["agent_discoverable"]):
                meta_fields_changed = (
                    (body.title is not None and lib.clean_single_line(body.title, 160) != calc["title"])
                    or (body.description is not None and body.description.strip()[:1000] != (calc["description"] or ""))
                    or (body.when_to_use is not None and lib.clean_single_line(body.when_to_use, 400) != (calc["when_to_use"] or ""))
                    or (body.category is not None and (lib.clean_single_line(body.category, 60) or "Custom") != (calc["category"] or "Custom"))
                    or (body.tags is not None and lib.clean_tags(body.tags) != list(calc["tags"] or []))
                )
                if meta_fields_changed:
                    raise HTTPException(
                        409,
                        "Agent-facing metadata on a discoverable shared calculator is frozen. Pause discovery first or submit an update promotion request for approval.",
                    )

            next_slug = calc["slug"]
            if body.slug is not None:
                if not is_personal:
                    raise HTTPException(400, "slug of a shared calculator cannot be renamed directly")
                next_slug = lib.normalize_slug(body.slug)
                clash = conn.execute(
                    """
                    select 1 from calculator_def
                    where scope = 'personal' and owner_id = %s and slug = %s and status <> 'archived' and calc_id <> %s
                    """,
                    (body.actor, next_slug, calc_id),
                ).fetchone()
                if clash:
                    raise HTTPException(409, f"you already have a personal calculator with slug '{next_slug}'")

            next_title = lib.clean_single_line(body.title, 160) if body.title is not None else calc["title"]
            if not next_title:
                raise HTTPException(400, "title cannot be blank")
            next_desc = body.description.strip()[:1000] if body.description is not None else calc["description"]
            next_when = (
                lib.clean_single_line(body.when_to_use, 400) if body.when_to_use is not None else calc["when_to_use"]
            )
            next_cat = lib.clean_single_line(body.category, 60) if body.category is not None else calc["category"]
            next_tags = lib.clean_tags(body.tags) if body.tags is not None else list(calc["tags"] or [])
            next_disc = (
                bool(body.agent_discoverable)
                if body.agent_discoverable is not None
                else bool(calc["agent_discoverable"])
            )
            next_status = body.status if body.status is not None else calc["status"]
            # Like discovery: whoever manages it can take a figure out at once, but putting one in needs approval.
            next_required = list(calc["required_for"] or [])
            if body.required_for is not None:
                wanted = house.clean_figures(body.required_for)
                if wanted and is_personal:
                    raise HTTPException(400, "a personal calculator can't be required; share it for approval first")
                if {lib.figure_key(n) for n in wanted} - {lib.figure_key(n) for n in next_required}:
                    raise HTTPException(
                        409,
                        "Making a shared calculator required for a figure needs approval. Submit a promotion request with request_kind='enable_discovery'.",
                    )
                next_required = wanted
            back = next_status == "active" and calc["status"] != "active" and next_disc
            if back and next_required and (
                conflict := lib.required_conflict(
                    conn, scope=calc["scope"], space_id=calc["space_id"], group_id=calc["group_id"],
                    division_id=calc["division_id"], slug=next_slug, figures=next_required, calc_id=calc_id,
                )
            ):  # fmt: skip
                raise HTTPException(409, conflict)

            _scan_doc_dlp(conn, {}, next_title, next_desc, next_when, next_cat)
            from .content_guard import (
                check_text_dlp_global,
                classify_and_check_room_content,
                classify_text_to_label_ids,
                match_group_dlp_patterns,
            )

            patch_texts = [next_title, next_desc, next_when, next_cat, *next_tags]
            patch_extra_lids: list[int] = []
            if is_personal:
                dlp_lids = classify_text_to_label_ids(conn, patch_texts)
                if dlp_lids:
                    if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                        raise HTTPException(403, "This content is restricted and cannot be saved here.")
                    patch_extra_lids = dlp_lids
            elif calc["scope"] == "space" and calc.get("space_id"):
                sp_row = conn.execute("select * from space where space_id = %s", (calc["space_id"],)).fetchone()
                if sp_row:
                    patch_extra_lids = classify_and_check_room_content(
                        conn,
                        space=sp_row,
                        actor=body.actor,
                        texts=patch_texts,
                        existing_label_ids=calc.get("label_ids") or [],
                        epoch=int(sp_row["current_epoch"]),
                        enforce_actor=True,
                        enforce_epoch=True,
                        enforce_epoch_on_existing=False,
                    )
            elif calc["scope"] == "group" and calc.get("group_id"):
                dlp_lids = classify_text_to_label_ids(conn, patch_texts)
                if dlp_lids:
                    if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                        raise HTTPException(403, "This content is restricted and cannot be saved here.")
                    matched = match_group_dlp_patterns(conn, patch_texts)
                    if not (matched <= {calc["group_id"]}):
                        raise HTTPException(403, "This content is restricted and cannot be saved in this scope.")
                    patch_extra_lids = dlp_lids
            else:
                check_text_dlp_global(conn, texts=patch_texts, actor=body.actor)

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            try:
                updated = conn.execute(
                    """
                    update calculator_def
                    set slug = %s, title = %s, description = %s, when_to_use = %s, category = %s,
                        tags = %s, agent_discoverable = %s, required_for = %s, status = %s, updated_by = %s,
                        label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                     from unnest(calculator_def.label_ids || %s::int[]) as x),
                        updated_at = now()
                    where calc_id = %s
                    returning *
                    """,
                    (
                        next_slug,
                        next_title,
                        next_desc,
                        next_when,
                        next_cat or "Custom",
                        next_tags,
                        next_disc,
                        next_required,
                        next_status,
                        body.actor,
                        patch_extra_lids,
                        calc_id,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as exc:
                raise HTTPException(409, f"slug '{next_slug}' is already in use by another active calculator") from exc
            return _serialize_library_detail(conn, dict(updated), viewer=body.actor)

    @router.post("/v1/calculators/{calc_id}/versions", status_code=201)
    def save_personal_calculator_version(
        calc_id: str, body: LibraryCalculatorVersionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Save a new version on a personal calculator (atomically with optional metadata; shared calcs update via approval)."""
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor)
            lib.require_user_authoring_enabled(conn, body.actor)
            calc = conn.execute("select * from calculator_def where calc_id = %s for update", (calc_id,)).fetchone()
            # Low (existence oracle): always check readability first so unreadable shared calc IDs return 404, not 409.
            if not calc or not lib.can_read_calculator(
                conn,
                dict(calc),
                body.actor,
                v_divs=lib.viewer_divisions(conn, body.actor, person),
                v_space_memberships=lib.viewer_space_memberships(conn, body.actor),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] != "personal":
                raise HTTPException(
                    409,
                    "Shared calculators cannot be edited in place. Fork to My Calculators and submit an update promotion request for approval.",
                )

            raw_doc = lib.strip_room_provenance(body.document)
            try:
                doc, warnings = sm.normalise(raw_doc)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            model = sm.load(doc)

            if body.test_cases is not None:
                norm_tests, _res = lib.validate_and_run_test_cases(model, body.test_cases)
            else:
                # M5: Never silently drop existing golden test cases when they no longer validate against the new model!
                prev_ver = conn.execute(
                    "select test_cases from calculator_def_version where calc_id = %s and version = %s",
                    (calc_id, calc["active_version"]),
                ).fetchone()
                prev_tests = list((prev_ver or {}).get("test_cases") or [])
                norm_tests, _res = lib.validate_and_run_test_cases(model, prev_tests)

            next_slug = calc["slug"]
            if body.slug is not None:
                next_slug = lib.normalize_slug(body.slug)
                if next_slug != calc["slug"]:
                    clash = conn.execute(
                        """
                        select 1 from calculator_def
                        where scope = 'personal' and owner_id = %s and slug = %s and status <> 'archived' and calc_id <> %s
                        """,
                        (body.actor, next_slug, calc_id),
                    ).fetchone()
                    if clash:
                        raise HTTPException(409, f"you already have a personal calculator with slug '{next_slug}'")

            next_when = lib.clean_single_line(body.when_to_use, 400) if body.when_to_use is not None else calc["when_to_use"]
            next_cat = (lib.clean_single_line(body.category, 60) or "Custom") if body.category is not None else calc["category"]
            next_tags = lib.clean_tags(body.tags) if body.tags is not None else list(calc["tags"] or [])
            next_disc = (
                bool(body.agent_discoverable)
                if body.agent_discoverable is not None
                else bool(calc["agent_discoverable"])
            )
            change_note = lib.clean_single_line(body.change_note, 500)
            _scan_doc_dlp(conn, doc, change_note, next_when, next_cat)
            from .content_guard import classify_text_to_label_ids, extract_text_values

            ver_dlp_lids = classify_text_to_label_ids(
                conn, [*extract_text_values(doc), change_note, next_when, next_cat, *next_tags]
            )
            if ver_dlp_lids:
                if not label_set_readable(ver_dlp_lids, viewer_permitted(conn, body.actor)):
                    raise HTTPException(403, "This content is restricted and cannot be saved here.")
                conn.execute(
                    """update calculator_def
                       set label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                        from unnest(calculator_def.label_ids || %s::int[]) as x)
                       where calc_id = %s""",
                    (ver_dlp_lids, calc_id),
                )

            top = conn.execute(
                "select coalesce(max(version), 0) as v from calculator_def_version where calc_id = %s",
                (calc_id,),
            ).fetchone()
            next_ver = int(top["v"] or 0) + 1
            _raw, sha = lib.document_digest(doc)
            hl = words.headline(model)

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, created_by
                )
                values (%s, %s, %s, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s)
                """,
                (
                    new_id("clv"),
                    calc_id,
                    next_ver,
                    json.dumps(doc),
                    sha,
                    json.dumps(norm_tests),
                    json.dumps(hl),
                    change_note,
                    body.actor,
                ),
            )
            try:
                updated = conn.execute(
                    """
                    update calculator_def
                    set slug = %s, title = %s, description = %s, when_to_use = %s, category = %s,
                        tags = %s, agent_discoverable = %s, active_version = %s, updated_by = %s, updated_at = now()
                    where calc_id = %s
                    returning *
                    """,
                    (
                        next_slug,
                        lib.clean_single_line(doc["title"], 160),
                        doc.get("description", ""),
                        next_when,
                        next_cat,
                        next_tags,
                        next_disc,
                        next_ver,
                        body.actor,
                        calc_id,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as exc:
                raise HTTPException(409, f"slug '{next_slug}' is already in use") from exc
            return {**_serialize_library_detail(conn, dict(updated), viewer=body.actor), "warnings": warnings}

    @router.delete("/v1/calculators/{calc_id}")
    def archive_library_calculator(calc_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, actor)
            lib.require_calculators_enabled(conn, actor)
            calc = conn.execute("select * from calculator_def where calc_id = %s for update", (calc_id,)).fetchone()
            if not calc or not lib.can_read_calculator(
                conn,
                dict(calc),
                actor,
                v_divs=lib.viewer_divisions(conn, actor, person),
                v_space_memberships=lib.viewer_space_memberships(conn, actor),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] == "space" and calc.get("space_id"):
                lib.require_calculators_enabled(conn, actor, space_id=calc["space_id"])
            if not lib.can_manage_calculator(conn, dict(calc), actor):
                raise HTTPException(403, "not authorized to archive this calculator")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """
                update calculator_def
                set status = 'archived', agent_discoverable = false, updated_by = %s, updated_at = now()
                where calc_id = %s
                """,
                (actor, calc_id),
            )
            return {"archived": True, "calc_id": calc_id}

    @router.post("/v1/calculators/{calc_id}/instantiate", status_code=201)
    def instantiate_library_calculator(
        calc_id: str, body: CalculatorInstantiateIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Instantiate any visible library calculator into a room (allowed whenever `calculators` is ON; personal requires authoring ON)."""
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor, space_id=body.space_id)
            lib.ensure_builtin_library_calculators(conn)
            calc = conn.execute(
                """
                select c.*, v.document, v.document_sha256
                from calculator_def c
                join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
                where c.calc_id = %s and c.status <> 'archived'
                """,
                (calc_id,),
            ).fetchone()
            if not calc or not lib.can_read_calculator(
                conn,
                dict(calc),
                body.actor,
                v_divs=lib.viewer_divisions(conn, body.actor, person),
                v_space_memberships=lib.viewer_space_memberships(conn, body.actor),
            ):
                raise HTTPException(404, "calculator not found")
            # M2: When user authoring is OFF, only approved shared/built-in calculators may be instantiated.
            if calc["scope"] == "personal":
                lib.require_user_authoring_enabled(conn, body.actor, space_id=body.space_id)
            space, mem, mine = _require_viewer_space(conn, body.space_id, body.actor)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "this session is archived")
            raw_doc = deepcopy(
                calc["document"] if isinstance(calc["document"], dict) else json.loads(calc["document"])
            )
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            doc, warnings = sm.normalise(raw_doc, saved=True)
            model = sm.load(doc)
            _scan_doc_dlp(conn, doc)
            # M3: Propagate any carried IFC label_ids from copied calculators and enforce room epoch eligibility!
            calc_labels = list(calc.get("label_ids") or [])
            lids = sorted(set(_division_upload_labels(conn, space)) | set(calc_labels))
            if not label_set_readable(lids, mine):
                raise HTTPException(403, "you can't create a calculator in this space with your current access")
            if calc_labels:
                from .helpers import epoch_info

                ep = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
                ep_permitted = set((ep or {}).get("permitted_label_ids") or [])
                if not set(calc_labels).issubset(ep_permitted):
                    raise HTTPException(
                        403,
                        "this calculator carries restricted data labels that are not permitted in the destination room",
                    )
            actor = _principal(conn, body.actor)
            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=int(space["current_epoch"]),
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=body.actor,
                actor_name=actor.get("display_name") or body.actor,
                uploaded_by=body.actor,
                template_id=calc["slug"],
                extra_meta={
                    "library_calc_id": calc["calc_id"],
                    "library_version": int(calc["active_version"]),
                    "library_sha256": calc["document_sha256"],
                },
                post_message=body.post_message,
            )
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return {**_serialize_scenario(conn, space, art, versions, viewer=body.actor), "warnings": warnings}

    # -------------------------------------------------------------- promotion workflow (Layer 3)

    @router.post("/v1/calculators/{calc_id}/promotions", status_code=201)
    def create_promotion_request(
        calc_id: str, body: PromotionCreateIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Submit a frozen calculator snapshot for Temporal multi-stage approval to a broader scope."""
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor, space_id=body.target_space_id)
            # M2: Gate ALL promotion requests (including enable_discovery) behind calculators.user_authoring.
            lib.require_user_authoring_enabled(conn, body.actor, space_id=body.target_space_id)
            lib.ensure_builtin_library_calculators(conn)

            src = conn.execute(
                """
                select c.*, v.document, v.document_sha256, v.test_cases
                from calculator_def c
                join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
                where c.calc_id = %s and c.status <> 'archived'
                """,
                (calc_id,),
            ).fetchone()
            v_divs = lib.viewer_divisions(conn, body.actor, person)
            v_space_mems = lib.viewer_space_memberships(conn, body.actor)
            if not src or not lib.can_read_calculator(
                conn, dict(src), body.actor, v_divs=v_divs, v_space_memberships=v_space_mems
            ):
                raise HTTPException(404, "calculator not found")
            # M3: Never allow promoting a calculator definition that carries restricted IFC labels.
            if list(src.get("label_ids") or []):
                raise HTTPException(
                    422,
                    "This calculator was copied from a restricted room calculator carrying data labels and cannot be promoted to a shared library. Recreate the methodology with generic placeholder defaults.",
                )

            if body.request_kind == "enable_discovery":
                if src["scope"] == "personal":
                    raise HTTPException(400, "personal calculators can toggle agent_discoverable directly via PATCH")
                target_scope = src["scope"]
                target_space_id = src.get("space_id")
                target_group_id = src.get("group_id")
                target_division_id = src.get("division_id")
                target_slug = src["slug"]
                target_calc_id = src["calc_id"]
                desired_disc = True
            else:
                if src["scope"] != "personal" or src["owner_id"] != body.actor:
                    raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
                target_scope = body.target_scope
                target_space_id = body.target_space_id if target_scope == "space" else None
                target_group_id = body.target_group_id if target_scope == "group" else None
                target_division_id = body.target_division_id if target_scope == "division" else None
                target_slug = lib.normalize_slug(body.target_slug or src["slug"])
                target_calc_id = body.target_calc_id
                desired_disc = bool(body.desired_agent_discoverable)

            # Validate target scope existence and requester's eligibility to propose there.
            target_space_row: dict[str, Any] | None = None
            if target_scope == "space":
                if not target_space_id:
                    raise HTTPException(400, "target_space_id is required when target_scope='space'")
                sp, _ep, _mine = room_scope(conn, target_space_id, body.actor)
                if sp.get("archived_at") is not None:
                    raise HTTPException(409, "target space is archived")
                target_space_row = dict(sp)
            elif target_scope == "group":
                if not target_group_id:
                    raise HTTPException(400, "target_group_id is required when target_scope='group'")
                if not conn.execute("select 1 from acg_group where group_id = %s", (target_group_id,)).fetchone():
                    raise HTTPException(404, "unknown group")
                if target_group_id not in groups_of(conn, body.actor) and not can(conn, body.actor, "calculators.manage"):
                    raise HTTPException(403, "you must belong to the target group to promote a calculator to it")
            elif target_scope == "division":
                if not target_division_id:
                    raise HTTPException(400, "target_division_id is required when target_scope='division'")
                if not conn.execute("select 1 from division where division_id = %s", (target_division_id,)).fetchone():
                    raise HTTPException(404, "unknown division")
                if target_division_id not in v_divs:
                    raise HTTPException(403, "you do not have access to the target division")

            # Resolve target_calc_id if an active calculator already exists at (target_scope, target_slug).
            existing_target = conn.execute(
                """
                select * from calculator_def
                where scope = %s and slug = %s and status <> 'archived'
                  and space_id is not distinct from %s
                  and group_id is not distinct from %s
                  and division_id is not distinct from %s
                """,
                (target_scope, target_slug, target_space_id, target_group_id, target_division_id),
            ).fetchone()
            if target_calc_id:
                explicit = conn.execute(
                    "select * from calculator_def where calc_id = %s and status <> 'archived'",
                    (target_calc_id,),
                ).fetchone()
                # H1: Enforce exact match on scope AND target_space_id / target_group_id / target_division_id!
                if (
                    not explicit
                    or explicit["scope"] != target_scope
                    or explicit.get("space_id") != target_space_id
                    or explicit.get("group_id") != target_group_id
                    or explicit.get("division_id") != target_division_id
                ):
                    raise HTTPException(404, "target_calc_id not found in target scope")
                target_slug = explicit["slug"]
                existing_target = explicit
            elif existing_target:
                target_calc_id = existing_target["calc_id"]

            request_kind = body.request_kind
            if request_kind == "publish" and existing_target is not None:
                request_kind = "update"

            # Prevent duplicate pending promotions for the exact same target scope + slug (also backed by partial unique index).
            dup = conn.execute(
                """
                select request_id from calculator_promotion_request
                where status = 'pending' and target_scope = %s and target_slug = %s
                  and target_space_id is not distinct from %s
                  and target_group_id is not distinct from %s
                  and target_division_id is not distinct from %s
                limit 1
                """,
                (target_scope, target_slug, target_space_id, target_group_id, target_division_id),
            ).fetchone()
            if dup:
                raise HTTPException(
                    409,
                    f"a pending promotion request ({dup['request_id']}) already exists for '{target_slug}' in this scope",
                )

            # Freeze immutable snapshot, strip room provenance, normalize, run DLP & golden test cases.
            raw_doc = lib.strip_room_provenance(
                src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
            )
            try:
                doc, _warnings = sm.normalise(raw_doc)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            model = sm.load(doc)
            # M5: Require at least 1 golden test case for group, division, or global promotions.
            require_tests = target_scope in ("group", "division", "global") and request_kind != "enable_discovery"
            norm_tests, test_results = lib.validate_and_run_test_cases(
                model, list(src.get("test_cases") or []), require_non_empty=require_tests
            )
            if not test_results["all_passed"]:
                raise HTTPException(
                    422,
                    {
                        "message": f"{test_results['failed']} of {test_results['total']} golden test cases failed; fix the calculator before submitting for approval.",
                        "test_results": test_results,
                    },
                )

            # M5: On update promotions, also evaluate the target's existing published golden tests against the new document!
            if existing_target is not None and request_kind == "update":
                live_ver = conn.execute(
                    "select test_cases from calculator_def_version where calc_id = %s and version = %s",
                    (existing_target["calc_id"], existing_target["active_version"]),
                ).fetchone()
                old_tests = list((live_ver or {}).get("test_cases") or [])
                if old_tests:
                    try:
                        _otc, old_res = lib.validate_and_run_test_cases(model, old_tests)
                        test_results["existing_target_test_results"] = old_res
                    except HTTPException as exc:
                        detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
                        test_results["existing_target_test_results"] = {
                            "total": len(old_tests),
                            "passed": 0,
                            "failed": len(old_tests),
                            "all_passed": False,
                            "incompatible": True,
                            "error": detail.get("message") or str(exc.detail),
                            "cases": [],
                        }
                    old_names = {t.get("name", "").casefold() for t in old_tests if isinstance(t, dict)}
                    new_names = {t.get("name", "").casefold() for t in norm_tests if isinstance(t, dict)}
                    dropped = sorted(n for n in old_names if n and n not in new_names)
                    if dropped:
                        test_results["dropped_target_tests"] = dropped

            when_to_use = lib.clean_single_line(
                body.when_to_use if body.when_to_use is not None else src.get("when_to_use") or "", 400
            )
            category = lib.clean_single_line(
                body.category if body.category is not None else src.get("category") or "Custom", 60
            ) or "Custom"
            tags = lib.clean_tags(body.tags if body.tags is not None else list(src.get("tags") or []))
            rationale = lib.clean_single_line(body.rationale, 1000)
            if body.desired_required_for is not None:
                required_for = house.clean_figures(body.desired_required_for)
                if required_for and not desired_disc:
                    raise HTTPException(422, "agents must be able to find a calculator that is required; turn on agent discovery as well")
            else:
                required_for = list((existing_target or {}).get("required_for") or []) if desired_disc else []
            if required_for and all(o["format"] in ("yes_no", "date") for o in doc["outputs"]):
                raise HTTPException(422, "a calculator can only be required for a figure when one of its results is a number")
            if conflict := lib.required_conflict(
                conn, scope=target_scope, space_id=target_space_id, group_id=target_group_id, division_id=target_division_id,
                slug=target_slug, figures=required_for, calc_id=target_calc_id,
            ):  # fmt: skip
                raise HTTPException(409, conflict)
            _scan_doc_dlp(conn, doc, src["title"], src.get("description") or "", when_to_use, rationale, *required_for)
            from .content_guard import (
                check_text_dlp_global,
                classify_and_check_room_content,
                classify_text_to_label_ids,
                extract_text_values,
                match_group_dlp_patterns,
            )

            promo_texts = [
                *extract_text_values(doc),
                src["title"],
                src.get("description") or "",
                when_to_use,
                category,
                rationale,
                *tags,
                *required_for,
            ]
            if target_scope == "space" and target_space_row is not None:
                classify_and_check_room_content(
                    conn,
                    space=target_space_row,
                    actor=body.actor,
                    texts=promo_texts,
                    existing_label_ids=src.get("label_ids") or [],
                    epoch=int(target_space_row["current_epoch"]),
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=True,
                )
            elif target_scope == "group" and target_group_id:
                dlp_lids = classify_text_to_label_ids(conn, promo_texts)
                if dlp_lids:
                    if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                        raise HTTPException(403, "This content is restricted and cannot be promoted here.")
                    matched = match_group_dlp_patterns(conn, promo_texts)
                    if not (matched <= {target_group_id}):
                        raise HTTPException(403, "This content is restricted and cannot be promoted to this group.")
            else:
                check_text_dlp_global(conn, texts=promo_texts, actor=body.actor)

            _raw, sha = lib.document_digest(doc)
            policy = lib.resolve_approval_policy(conn, target_scope, target_division_id)
            raw_stages = list(policy.get("stages") or [])
            # M12: Private rooms default to `room_peer` approval rather than firm-wide admins outside the room.
            if (
                target_scope == "space"
                and target_space_row is not None
                and target_space_row.get("kind") == "private"
                and policy.get("policy_id") == "cap_default_space"
            ):
                raw_stages = [{"kind": "room_peer", "label": "Room member"}]
            if not raw_stages:
                raise HTTPException(400, "approval policy must have at least one stage")

            snapped_stages = [
                {
                    "stage": i + 1,
                    "kind": st["kind"],
                    **({"id": st["id"]} if st.get("id") else {}),
                    "label": st.get("label") or st.get("id") or st["kind"],
                    "status": "pending",
                    "decided_by": None,
                    "decided_at": None,
                }
                for i, st in enumerate(raw_stages)
            ]

            # M6: Snapshot allow_self_approve on the request; never let a policy editor benefit on their own submission.
            policy_allow_self = bool(policy.get("allow_self_approve", False))
            if policy.get("updated_by") == body.actor:
                policy_allow_self = False

            auto_apply = False
            if (
                len(snapped_stages) == 1
                and policy_allow_self
                and lib.principal_matches_promotion_stage(
                    conn,
                    body.actor,
                    snapped_stages[0],
                    {"target_scope": target_scope, "target_space_id": target_space_id, "target_division_id": target_division_id},
                )
            ):
                auto_apply = True
                now_iso = datetime.now(UTC).isoformat()
                snapped_stages[0]["status"] = "approved"
                snapped_stages[0]["decided_by"] = body.actor
                snapped_stages[0]["decided_at"] = now_iso

            req_id = new_id("cpr")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            try:
                row = conn.execute(
                    """
                    insert into calculator_promotion_request (
                      request_id, request_kind, source_calc_id, source_version,
                      target_scope, target_space_id, target_group_id, target_division_id,
                      target_slug, target_calc_id, desired_agent_discoverable,
                      title, description, when_to_use, category, tags,
                      document_snapshot, document_sha256, test_cases_snapshot, test_results,
                      rationale, requested_by, stages, current_stage, allow_self_approve,
                      reminder_hours, ttl_hours, status, desired_required_for
                    )
                    values (
                      %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                      %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s
                    )
                    returning *
                    """,
                    (
                        req_id,
                        request_kind,
                        src["calc_id"],
                        int(src["active_version"]),
                        target_scope,
                        target_space_id,
                        target_group_id,
                        target_division_id,
                        target_slug,
                        target_calc_id,
                        desired_disc,
                        src["title"],
                        src.get("description") or "",
                        when_to_use,
                        category,
                        tags,
                        json.dumps(doc),
                        sha,
                        json.dumps(norm_tests),
                        json.dumps(test_results),
                        rationale,
                        body.actor,
                        json.dumps(snapped_stages),
                        len(snapped_stages) if auto_apply else 0,
                        policy_allow_self,
                        int(policy.get("reminder_hours") or 24),
                        int(policy.get("ttl_hours") or 168),
                        "approved" if auto_apply else "pending",
                        required_for if body.desired_required_for is not None else None,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as exc:
                raise HTTPException(
                    409, f"a pending promotion request already exists for '{target_slug}' in this scope"
                ) from exc

            if auto_apply:
                try:
                    applied = lib.apply_calculator_promotion_in_tx(conn, dict(row), actor=body.actor)
                except ValueError as exc:
                    raise HTTPException(409, str(exc)) from exc
                return {
                    "applied": True,
                    "request": _enrich_promotion(conn, applied, viewer=body.actor, include_preview=True),
                }

            lib.notify_promotion_stage_in_tx(conn, dict(row), reminder=False)
            return {
                "applied": False,
                "request": _enrich_promotion(conn, dict(row), viewer=body.actor, include_preview=True),
            }

    @router.get("/v1/calculator-promotions/pending-count")
    def pending_promotion_count(viewer: str, _=EdgeOrCoreCaller) -> dict[str, int]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            if not is_feature_enabled(conn, "calculators", viewer):
                return {"count": 0}
            # M10: Load only lightweight metadata columns (no document_snapshot).
            rows = conn.execute(
                """
                select request_id, target_scope, target_space_id, target_group_id, target_division_id,
                       requested_by, stages, current_stage, allow_self_approve, status
                from calculator_promotion_request
                where status = 'pending'
                order by created_at desc
                limit 100
                """
            ).fetchall()
            count = sum(1 for r in rows if lib.can_decide_promotion_stage(conn, dict(r), viewer)[0])
            return {"count": count}

    @router.get("/v1/calculator-promotions")
    def list_promotions(
        viewer: str,
        status: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            lib.require_calculators_enabled(conn, viewer)
            params: list[Any] = []
            where = ""
            if status and status != "all":
                where = "where r.status = %s"
                params.append(status)
            # M10: Select metadata columns only (never load full snapshots on list).
            rows = conn.execute(
                f"""
                select {_PROMO_META_COLUMNS}, p.display_name as requested_by_name
                from calculator_promotion_request r
                left join principal p on p.principal_id = r.requested_by
                {where}
                order by case when r.status = 'pending' then 0 else 1 end, r.created_at desc
                limit 100
                """,
                params,
            ).fetchall()
            visible_rows: list[dict[str, Any]] = []
            for r in rows:
                rd = dict(r)
                can_view, _can_snap, _can_dec, _why = _promotion_viewer_access(conn, rd, viewer)
                if can_view:
                    visible_rows.append(rd)
            label_maps = _batch_scope_label_maps(conn, visible_rows)
            return [
                _enrich_promotion(conn, rd, viewer=viewer, include_preview=False, label_maps=label_maps)
                for rd in visible_rows
            ]

    @router.get("/v1/calculator-promotions/{request_id}")
    def get_promotion(request_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            lib.require_calculators_enabled(conn, viewer)
            row = conn.execute(
                """
                select r.*, p.display_name as requested_by_name
                from calculator_promotion_request r
                left join principal p on p.principal_id = r.requested_by
                where r.request_id = %s
                """,
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            rd = dict(row)
            can_view, can_snap, _can_dec, _why = _promotion_viewer_access(conn, rd, viewer)
            if not can_view:
                raise HTTPException(404, "promotion request not found")
            return _enrich_promotion(conn, rd, viewer=viewer, include_preview=can_snap)

    @router.post("/v1/calculator-promotions/{request_id}/decide")
    def decide_promotion(
        request_id: str, body: PromotionDecisionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.principal_id)
            lib.require_calculators_enabled(conn, body.principal_id)
            late = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update", (request_id,)
            ).fetchone()
            expired = bool(late) and window_over(late, late["ttl_hours"])
            if expired:
                _expire(conn, late)
        if expired:  # outside the transaction, so that it stays expired
            raise HTTPException(409, WINDOW_OVER)
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update",
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            ok, why = lib.can_decide_promotion_stage(conn, dict(row), body.principal_id)
            if not ok:
                raise HTTPException(403, why or "not authorized to decide this stage")

            # H5: Verify reviewed_sha256 matches the immutable snapshot when provided on approval.
            if body.allow and body.reviewed_sha256 is not None and body.reviewed_sha256.strip() != row["document_sha256"]:
                raise HTTPException(
                    409,
                    "reviewed_sha256 does not match the promotion snapshot; reload and review the current snapshot before approving.",
                )

            clean_reason = lib.clean_single_line(body.reason, 1000) or None
            if clean_reason:
                from .content_guard import check_text_dlp_global, classify_and_check_room_content

                if row.get("target_scope") == "space" and row.get("target_space_id"):
                    sp_row = conn.execute(
                        "select * from space where space_id = %s", (row["target_space_id"],)
                    ).fetchone()
                    if sp_row:
                        classify_and_check_room_content(
                            conn,
                            space=sp_row,
                            actor=body.principal_id,
                            texts=[clean_reason],
                            existing_label_ids=[],
                            epoch=int(sp_row["current_epoch"]),
                            enforce_actor=True,
                            enforce_epoch=True,
                        )
                else:
                    check_text_dlp_global(conn, texts=[clean_reason], actor=body.principal_id)
            stages, outcome, next_idx = advance_stage_decision(
                row["stages"] or [],
                int(row["current_stage"] or 0),
                principal_id=body.principal_id,
                allow=body.allow,
                reason=clean_reason,
            )

            conn.execute("select set_config('conclave.actor', %s, true)", (body.principal_id,))
            decider = principal_name(conn, body.principal_id)

            if outcome == "declined":
                # H2: Redact personal calculator snapshot on decline while keeping SHA & audit metadata.
                updated = conn.execute(
                    """
                    update calculator_promotion_request
                    set status = 'declined',
                        document_snapshot = null,
                        test_cases_snapshot = null,
                        stages = %s::jsonb,
                        decision_reason = %s,
                        updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                    (json.dumps(stages), clean_reason, request_id),
                ).fetchone()
                settle_calculator_promotion(
                    conn, request_id, f"Declined by {decider}", notify_users=(body.principal_id,)
                )
                if row["requested_by"] != body.principal_id:
                    notify(
                        conn,
                        [row["requested_by"]],
                        kind="approval.decided",
                        severity="info",
                        title=f"Calculator promotion declined: {row['title']}",
                        body=clean_reason or f"{body.principal_id} declined the request.",
                        link="/scenarios",
                        dedupe_key=f"calc_promo_dec:{request_id}:declined",
                        source={"calculator_promotion_id": request_id},
                    )
                return {
                    "applied": False,
                    "request": _enrich_promotion(conn, dict(updated), viewer=body.principal_id, include_preview=False),
                }

            if outcome == "next_stage":
                updated = conn.execute(
                    """
                    update calculator_promotion_request
                    set stages = %s::jsonb, current_stage = %s,
                        decision_reason = coalesce(%s, decision_reason), updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                    (json.dumps(stages), next_idx, clean_reason, request_id),
                ).fetchone()
                settle_calculator_promotion(
                    conn,
                    request_id,
                    f"{decider} approved this step",
                    up_to_stage=next_idx,
                    notify_users=(body.principal_id,),
                )
                lib.notify_promotion_stage_in_tx(conn, dict(updated), reminder=False)
                return {
                    "applied": False,
                    "request": _enrich_promotion(conn, dict(updated), viewer=body.principal_id, include_preview=False),
                }

            # Final stage approved: mark approved and apply immediately in-tx (Temporal apply activity is idempotent).
            updated = conn.execute(
                """
                update calculator_promotion_request
                set status = 'approved', stages = %s::jsonb, current_stage = %s,
                    decision_reason = coalesce(%s, decision_reason), updated_at = now()
                where request_id = %s
                returning *
                """,
                (json.dumps(stages), len(stages), clean_reason, request_id),
            ).fetchone()
            try:
                applied = lib.apply_calculator_promotion_in_tx(conn, dict(updated), actor=body.principal_id)
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from exc
            settle_calculator_promotion(
                conn, request_id, f"Approved by {decider}", notify_users=(body.principal_id,)
            )
            if row["requested_by"] != body.principal_id:
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Calculator published: {row['title']}",
                    body=f"Approved by {body.principal_id} and live at {applied['target_scope']} scope (v{applied['applied_version']}).",
                    link="/scenarios",
                    dedupe_key=f"calc_promo_dec:{request_id}:applied",
                    source={
                        "calculator_promotion_id": request_id,
                        "applied_calc_id": applied["applied_calc_id"],
                    },
                )
            return {
                "applied": True,
                "request": _enrich_promotion(conn, applied, viewer=body.principal_id, include_preview=False),
            }

    @router.post("/v1/calculator-promotions/{request_id}/cancel")
    def cancel_promotion(
        request_id: str, body: PromotionCancelIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            lib.require_calculators_enabled(conn, body.actor)
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update",
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            if row["requested_by"] != body.actor and not can(conn, body.actor, "calculators.manage"):
                raise HTTPException(403, "only the requester or a calculator manager can cancel this request")
            if row["status"] != "pending":
                raise HTTPException(409, f"cannot cancel promotion in status {row['status']!r}")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            # H2: Redact personal calculator snapshot on withdrawal while keeping SHA & audit metadata.
            updated = conn.execute(
                """
                update calculator_promotion_request
                set status = 'cancelled',
                    document_snapshot = null,
                    test_cases_snapshot = null,
                    decision_reason = %s,
                    updated_at = now()
                where request_id = %s
                returning *
                """,
                (lib.clean_single_line(body.reason, 500) or "Withdrawn by requester", request_id),
            ).fetchone()
            settle_calculator_promotion(conn, request_id, "No longer needed", notify_users=(body.actor,))
            return {"request": _enrich_promotion(conn, dict(updated), viewer=body.actor, include_preview=False)}

    # -------------------------------------------------------------- internal Temporal callbacks (C1: AgentsOrCoreCaller only!)

    @router.get("/v1/internal/calculator-promotions/{request_id}")
    def internal_get_promotion(request_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            out = dict(row)
            out.pop("document_snapshot", None)
            out.pop("test_cases_snapshot", None)
            return out

    @router.post("/v1/internal/calculator-promotions/{request_id}/notify")
    def internal_notify_stage(
        request_id: str, body: PromotionNotifyIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            notified = lib.notify_promotion_stage_in_tx(conn, dict(row), reminder=body.reminder)
            return {"notified": notified}

    @router.post("/v1/internal/calculator-promotions/{request_id}/apply")
    def internal_apply_promotion(request_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            stages = row.get("stages") or []
            actor = (stages[-1].get("decided_by") if stages else None) or row["requested_by"]
            try:
                with conn.transaction():
                    applied = lib.apply_calculator_promotion_in_tx(conn, dict(row), actor=actor)
            except ValueError as exc:
                if row["status"] != "approved":
                    raise HTTPException(409, str(exc)) from exc
                # It can never be published any more, so it ends here and the person who asked hears why.
                applied = conn.execute(
                    """update calculator_promotion_request
                       set status = 'cancelled', document_snapshot = null, test_cases_snapshot = null,
                           decision_reason = %s, updated_at = now()
                       where request_id = %s returning *""",
                    (str(exc)[:500], request_id),
                ).fetchone()
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Calculator could not be published: {row['title']}",
                    body=f"It was approved, but {exc}.",
                    link="/scenarios",
                    dedupe_key=f"calc_promo_dec:{request_id}:cancelled",
                    source={"calculator_promotion_id": request_id},
                )
            out = dict(applied)
            out.pop("document_snapshot", None)
            out.pop("test_cases_snapshot", None)
            return out

    @router.post("/v1/internal/calculator-promotions/{request_id}/expire")
    def internal_expire_promotion(request_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            if row["status"] != "pending":
                out = dict(row)
                out.pop("document_snapshot", None)
                out.pop("test_cases_snapshot", None)
                return out
            updated = _expire(conn, row)
            out = dict(updated)
            out.pop("document_snapshot", None)
            out.pop("test_cases_snapshot", None)
            return out

    # -------------------------------------------------------------- agent discovery & execution

    @router.get("/v1/tasks/{task_id}/calculators")
    def list_task_calculators(task_id: str, _=AgentsOrCoreCaller) -> list[dict[str, Any]]:
        """Compact catalog of agent-discoverable calculators for prompt context (<available_calculators>)."""
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            # A run that may only run calculators still has to know which ones it must run.
            if all(check_tool_policy_allowed(conn, task, space, f"scenarios.{x}") is not None for x in ("list", "run")):
                return []
            if not is_feature_enabled(conn, "calculators.agents", task["requested_by"], space_id=space["space_id"]):
                return []

            lib_rows = lib.visible_library_for_task(
                conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
            )
            room_rows = _visible_room_scenarios_for_task(conn, task, space, min_ep, permitted)

            # M9: Reserve dedicated slots for room calculators so >20 library entries never crowd out room calculators.
            room_cap = min(len(room_rows), lib.MAX_ROOM_IN_CONTEXT)
            lib_cap = min(len(lib_rows), lib.MAX_CALCULATORS_IN_CONTEXT - room_cap)
            # The required ones first: they are the ones that must not fall off the end.
            must: dict[str, list[str]] = {}
            for name, r in house.in_rank(lib_rows):
                must.setdefault(r["calc_id"], []).append(name)
            chosen_lib = sorted(lib_rows, key=lambda r: r["calc_id"] not in must)[:lib_cap]
            chosen_room = room_rows[:room_cap]
            label_maps = _batch_scope_label_maps(conn, chosen_lib)

            out: list[dict[str, Any]] = []
            for r in chosen_lib:
                doc = r["document"] if isinstance(r["document"], dict) else json.loads(r["document"])
                out.append(
                    {
                        "source": "library",
                        "calc_id": r["calc_id"],
                        "slug": r["slug"],
                        "scope": r["scope"],
                        "scope_label": _scope_label(conn, r, label_maps),
                        "version": int(r["active_version"]),
                        "title": r["title"],
                        "description": r.get("description") or "",
                        "when_to_use": r.get("when_to_use") or "",
                        "category": r.get("category") or "Custom",
                        "inputs": [i["name"] for i in doc.get("inputs") or []],
                        "outputs": [o["name"] for o in doc.get("outputs") or []],
                        **({"required_for": must[r["calc_id"]]} if r["calc_id"] in must else {}),
                    }
                )

            for art in chosen_room:
                meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
                doc = json.loads(art["inline_content"])
                out.append(
                    {
                        "source": "room",
                        "scenario_id": art["artifact_id"],
                        "series_id": art["series_id"],
                        "scope": "room",
                        "scope_label": f"Room: {space['name']}",
                        "version": int(art["version"]),
                        "title": art["title"] or art["artifact_id"],
                        "description": str(meta.get("description") or ""),
                        "when_to_use": "",
                        "inputs": [i["name"] for i in doc.get("inputs") or []],
                        "outputs": [o["name"] for o in doc.get("outputs") or []],
                    }
                )
            return out

    @router.post("/v1/tasks/{task_id}/calculators/check")
    def check_task_answer(task_id: str, body: AnswerCheckIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Before an answer goes out: the required figures it states that no house calculator backs. Changes nothing."""
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            rules = house.rules_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            if not rules:
                return {"missing": []}
            found = house.check_answer(conn, task, space, body.text, rules, min_ep=min_ep, permitted=permitted)
            return {"missing": found.missing}

    @router.post("/v1/tasks/{task_id}/scenarios/list")
    def agent_list_scenarios(
        task_id: str, body: AgentScenarioListIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.list`: list opt-in library calculators and room calculators with input/output schemas."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.list")
            wanted = _query_words(body.query)
            # (how well it fits, what the agent gets, its labels, the read to log)
            found: list[tuple[float, dict[str, Any], list[int], tuple[str, list[int], dict[str, Any]] | None]] = []
            looked_at = 0

            if body.scope != "room":
                vis_lib = lib.visible_library_for_task(
                    conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
                )
                label_maps = _batch_scope_label_maps(conn, vis_lib)
                must: dict[str, list[str]] = {}
                for name, r in house.in_rank(vis_lib):
                    must.setdefault(r["calc_id"], []).append(name)
                for r in vis_lib:
                    if body.scope != "all" and r["scope"] != body.scope:
                        continue
                    doc = r["document"] if isinstance(r["document"], dict) else json.loads(r["document"])
                    looked_at += 1
                    fit = _fit(
                        wanted,
                        [r["title"], r["slug"], *must.get(r["calc_id"], [])],
                        [r["description"], r["when_to_use"], r["category"], *(r["tags"] or []), *_field_words(doc)],
                    )
                    if fit is None:
                        continue
                    r_labels = list(r.get("label_ids") or [])
                    read = (
                        f"{r['calc_id']}@v{r['active_version']}",
                        r_labels,
                        {"kind": "library_list", "slug": r["slug"], "title": r["title"]},
                    )
                    found.append((
                        fit,
                        {
                            "source": "library",
                            "calc_id": r["calc_id"],
                            "slug": r["slug"],
                            "scope": r["scope"],
                            "scope_label": _scope_label(conn, r, label_maps),
                            "version": int(r["active_version"]),
                            "title": r["title"],
                            "description": r.get("description") or "",
                            "when_to_use": r.get("when_to_use") or "",
                            "category": r.get("category") or "Custom",
                            "tags": list(r.get("tags") or []),
                            **({"required_for": must[r["calc_id"]]} if r["calc_id"] in must else {}),
                            "has_periods": bool(doc.get("periods")),
                            "inputs": _compact_input_schema(doc),
                            "outputs": _compact_output_schema(doc),
                        },
                        r_labels,
                        read if r_labels else None,
                    ))

            if body.include_room and body.scope in ("all", "room"):
                for art in _visible_room_scenarios_for_task(conn, task, space, min_ep, permitted):
                    doc = json.loads(art["inline_content"])
                    looked_at += 1
                    fit = _fit(wanted, [doc["title"]], [doc.get("description", ""), *_field_words(doc)])
                    if fit is None:
                        continue
                    art_labels = list(art.get("label_ids") or [])
                    found.append((
                        fit,
                        {
                            "source": "room",
                            "scenario_id": art["artifact_id"],
                            "series_id": art["series_id"],
                            "scope": "room",
                            "scope_label": f"Room: {space['name']}",
                            "version": int(art["version"]),
                            "title": doc["title"],
                            "description": doc.get("description", ""),
                            "has_periods": bool(doc.get("periods")),
                            "inputs": _compact_input_schema(doc),
                            "outputs": _compact_output_schema(doc),
                        },
                        art_labels,
                        # H3: Record authoritative read_log entry for EVERY room calculator whose figures are returned!
                        (
                            art["artifact_id"],
                            art_labels,
                            {"kind": "scenario_list", "artifact_id": art["artifact_id"], "title": doc["title"]},
                        ),
                    ))

            found.sort(key=lambda f: -f[0])
            top = found[:MAX_LISTED]
            reads = [read for *_x, read in top if read]
            if reads:
                log_reads(conn, task, "scenarios", reads)
            note = ""
            if wanted and not found and looked_at:
                note = (
                    f"No calculator fits '{body.query.strip()[:80]}'. There are {looked_at} here in all: call scenarios__list "
                    "without a query to see them before you work it out another way."
                )
            elif len(found) > len(top):
                note = f"Showing the {len(top)} best of {len(found)}. Search with more exact words to see others."
            return {
                "calculators": [item for _fit_, item, *_x in top],
                "count": len(found),
                **({"note": note} if note else {}),
                "label_ids": sorted({lid for _f, _i, labels, _r in top for lid in labels}),
            }

    @router.post("/v1/tasks/{task_id}/scenarios/run")
    def agent_run_scenario(
        task_id: str, body: AgentScenarioRunIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.run`: pure, deterministic single or batch evaluation of a discoverable calculator."""
        if not any((body.slug, body.calc_id, body.scenario_id)):
            raise HTTPException(400, "provide one of slug, calc_id, or scenario_id")

        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.run")

            source_kind: str
            ref_id: str
            title: str
            version: int
            slug: str | None = None
            scope_str = "room"
            doc: dict[str, Any]
            sha = ""
            inherited_labels: list[int] = []
            match: dict[str, Any] | None = None

            if body.scenario_id:
                art = conn.execute(
                    "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                    (body.scenario_id, space["space_id"], SCENARIO_KIND),
                ).fetchone()
                if art:
                    if art["epoch"] < min_ep or art["epoch"] > int(task["epoch"]) or not label_set_readable(art["label_ids"], permitted):
                        art = None
                else:
                    # Low: Series fallback picks latest READABLE version (matching epoch + permitted labels).
                    candidates = conn.execute(
                        """
                        select * from artifact
                        where series_id = %s and space_id = %s and kind = %s and deleted_at is null
                          and epoch >= %s and epoch <= %s
                        order by version desc, created_at desc
                        """,
                        (body.scenario_id, space["space_id"], SCENARIO_KIND, min_ep, int(task["epoch"])),
                    ).fetchall()
                    art = next((c for c in candidates if label_set_readable(c["label_ids"], permitted)), None)
                if not art:
                    raise HTTPException(404, "calculator not found")
                source_kind = "room"
                ref_id = art["artifact_id"]
                title = art["title"] or art["artifact_id"]
                version = int(art["version"])
                doc = json.loads(art["inline_content"])
                sha = lib.document_digest(doc)[1]
                inherited_labels = list(art["label_ids"] or [])
            else:
                visible = lib.visible_library_for_task(
                    conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
                )
                if body.calc_id:
                    match = next((c for c in visible if c["calc_id"] == body.calc_id), None)
                elif body.slug:
                    want = body.slug.strip().lower().lstrip("/")
                    match = next((c for c in visible if c["slug"] == want), None)
                if not match:
                    raise HTTPException(
                        404,
                        "calculator not found or not discoverable in this space (call scenarios__list to see available calculators)",
                    )
                source_kind = "library"
                ref_id = f"{match['calc_id']}@v{match['active_version']}"
                title = match["title"]
                version = int(match["active_version"])
                slug = match["slug"]
                scope_str = match["scope"]
                doc = match["document"] if isinstance(match["document"], dict) else json.loads(match["document"])
                sha = match["document_sha256"]
                inherited_labels = list(match.get("label_ids") or [])

            model = sm.load(doc)

            # Verify any cited input sources against read_log / room files (for base inputs AND any batch overrides!).
            extra_labels: set[int] = set(inherited_labels)
            if body.sources:
                input_sets_to_verify: list[dict[str, Any]] = [body.inputs]
                if body.batch:
                    input_sets_to_verify = [{**body.inputs, **item.inputs} for item in body.batch]
                for inp_set in input_sets_to_verify:
                    check_inputs: list[dict[str, Any]] = []
                    for inp_name, raw_src in body.sources.items():
                        if inp_name not in model.inputs:
                            raise HTTPException(
                                422,
                                {"message": f"unknown input `{inp_name}` in sources", "problems": [f"sources.{inp_name}: unknown input"]},
                            )
                        inp_copy = deepcopy(model.inputs[inp_name])
                        if inp_name in inp_set:
                            try:
                                inp_copy["default"] = model.read_values_freely({inp_name: inp_set[inp_name]})[0][inp_name]
                            except sm.ScenarioProblems as exc:
                                raise HTTPException(
                                    422, {"message": str(exc), "problems": [f"inputs.{inp_name}: {p}" for p in exc.problems]}
                                ) from exc
                        inp_copy["source"] = deepcopy(raw_src)
                        check_inputs.append(inp_copy)
                    src_labels, src_problems, _src_warnings = _check_and_enrich_agent_sources(
                        conn, task, space, permitted, {"inputs": check_inputs, "tables": []}
                    )
                    if src_problems:
                        raise HTTPException(422, {"message": "; ".join(src_problems), "problems": src_problems})
                    extra_labels |= src_labels

            def keep(checked: dict[str, Any], run: Any, warnings: list[str], case: str = "") -> dict[str, Any]:
                """Records the run, and returns what the agent has to know about it besides the results."""
                run_id = house.record_run(
                    conn, task, model, run, given=checked, source=source_kind, ref_id=ref_id,
                    calc_id=match["calc_id"] if match else None, slug=slug, version=version, title=title, sha=sha,
                    label_ids=extra_labels, case_label=case, warnings=warnings,
                )  # fmt: skip
                notice = house.example_notice(model, checked)
                return {
                    "run_id": run_id,
                    **({"example_inputs": [n for n in model.inputs if n not in checked], "example_inputs_notice": notice} if notice else {}),
                    **({"warnings": warnings} if warnings else {}),
                }

            if body.batch:
                if len(body.batch) > lib.MAX_BATCH_RUNS:
                    raise HTTPException(400, f"batch supports at most {lib.MAX_BATCH_RUNS} evaluations per call")
                batch_results: list[dict[str, Any]] = []
                for item in body.batch:
                    merged_in = {**body.inputs, **item.inputs}
                    try:
                        checked, warnings = model.read_values_freely(merged_in)
                    except sm.ScenarioProblems as exc:
                        raise HTTPException(
                            422,
                            {"message": f"{item.label}: {exc}", "problems": [f"{item.label}: {p}" for p in exc.problems]},
                        ) from exc
                    run = model.run(checked)
                    entry: dict[str, Any] = {
                        "label": item.label,
                        **keep(checked, run, warnings, item.label),
                        "inputs_used": {**model.starting(), **checked},
                        "results": _serialize_results(model, run),
                    }
                    if body.include_working:
                        entry["working"] = [
                            {
                                "name": f["name"],
                                "label": f["label"],
                                "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
                                "value": run.values[f["name"]] if not isinstance(run.values[f["name"]], sm.Failure) else None,
                            }
                            for f in doc["formulas"]
                        ]
                    batch_results.append(entry)

                log_reads(
                    conn,
                    task,
                    "scenarios",
                    [
                        (
                            ref_id,
                            sorted(extra_labels),
                            {
                                "kind": "calculation_batch",
                                "source": source_kind,
                                "slug": slug,
                                "scope": scope_str,
                                "version": version,
                                "title": title,
                                "sha256": sha,
                                "count": len(batch_results),
                            },
                        )
                    ],
                )
                return {
                    "source": source_kind,
                    "ref_id": ref_id,
                    **({"slug": slug} if slug else {}),
                    "scope": scope_str,
                    "version": version,
                    "title": title,
                    "document_sha256": sha,
                    "batch_results": batch_results,
                    "cite": CITE_RUN,
                    "label_ids": sorted(extra_labels),
                }

            # Single evaluation
            try:
                checked, warnings = model.read_values_freely(body.inputs)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            run = model.run(checked)
            serialized = _serialize_results(model, run)
            inputs_used = {**model.starting(), **checked}

            log_reads(
                conn,
                task,
                "scenarios",
                [
                    (
                        ref_id,
                        sorted(extra_labels),
                        {
                            "kind": "calculation",
                            "source": source_kind,
                            "slug": slug,
                            "scope": scope_str,
                            "version": version,
                            "title": title,
                            "sha256": sha,
                            "inputs": inputs_used,
                            "results": serialized,
                        },
                    )
                ],
            )
            resp: dict[str, Any] = {
                "source": source_kind,
                "ref_id": ref_id,
                **({"slug": slug} if slug else {}),
                "scope": scope_str,
                "version": version,
                "title": title,
                "document_sha256": sha,
                **keep(checked, run, warnings),
                "inputs_used": inputs_used,
                "results": serialized,
                "cite": CITE_RUN,
                "label_ids": sorted(extra_labels),
            }
            if model.periods:
                resp["period_labels"] = (doc.get("periods") or {}).get("labels") or []
                resp["period_rows"] = [
                    {
                        "name": f["name"],
                        "label": f["label"],
                        "values": [
                            sm.format_value(v, f["format"], f.get("unit", ""), f.get("decimals"))
                            for v in run.values[f["name"]]
                        ],
                    }
                    for f in doc["formulas"]
                    if f.get("per_period")
                ]
            if body.include_working:
                resp["working"] = [
                    {
                        "name": f["name"],
                        "label": f["label"],
                        "formula": f["formula"],
                        "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
                        "text": (
                            sm.format_value(run.values[f["name"]], f["format"], f.get("unit", ""), f.get("decimals"))
                            if not f.get("per_period")
                            else ""
                        ),
                    }
                    for f in doc["formulas"]
                ]
            return resp

    return router
