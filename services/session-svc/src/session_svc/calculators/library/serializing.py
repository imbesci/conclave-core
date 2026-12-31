from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.calculators import plain_words as words
from session_svc.calculators.library import access, differences, promotion_stages, text_cleaning
from session_svc.calculators.library import test_cases as library_test_cases
from session_svc.calculators.model import normalising
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.features.evaluation import is_feature_enabled
from session_svc.notifications.event_notices.settling import settle_calculator_promotion
from session_svc.notifications.notify import notify


def _unique_personal_slug(conn, owner_id: str, desired: str, *, exclude_calc_id: str | None = None) -> str:
    base = text_cleaning.normalize_slug(desired)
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
    div_ids = sorted(
        {
            str(r.get("division_id") or r.get("target_division_id"))
            for r in rows
            if r.get("division_id") or r.get("target_division_id")
        }
    )
    grp_ids = sorted(
        {
            str(r.get("group_id") or r.get("target_group_id"))
            for r in rows
            if r.get("group_id") or r.get("target_group_id")
        }
    )
    sp_ids = sorted(
        {
            str(r.get("space_id") or r.get("target_space_id"))
            for r in rows
            if r.get("space_id") or r.get("target_space_id")
        }
    )
    divs = (
        {
            r["division_id"]: r["display_name"]
            for r in conn.execute(
                "select division_id, display_name from division where division_id = any(%s::text[])",
                (div_ids,),
            ).fetchall()
        }
        if div_ids
        else {}
    )
    grps = (
        {
            r["group_id"]: r["display_name"]
            for r in conn.execute(
                "select group_id, display_name from acg_group where group_id = any(%s::text[])", (grp_ids,)
            ).fetchall()
        }
        if grp_ids
        else {}
    )
    sps = (
        {
            r["space_id"]: r["name"]
            for r in conn.execute(
                "select space_id, name from space where space_id = any(%s::text[])", (sp_ids,)
            ).fetchall()
        }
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
        can_decide, why_not = promotion_stages.can_decide_promotion_stage(conn, rd, viewer)
    decided_by_me = any(s.get("decided_by") == viewer for s in (rd.get("stages") or []))

    scope = rd.get("target_scope")
    div_id = rd.get("target_division_id")
    if scope == "space" and rd.get("target_space_id") and not div_id:
        sp = conn.execute(
            "select division_id from space where space_id = %s", (rd["target_space_id"],)
        ).fetchone()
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
    live_or_applied = status in ("pending", "approved", "applied")
    can_view_snapshot = bool(
        rd.get("document_snapshot") is not None
        and live_or_applied
        and (is_requester or can_decide or decided_by_me)
    )
    return can_view_meta, can_view_snapshot, can_decide, why_not


def _expire(conn, row: dict[str, Any]) -> dict[str, Any]:
    request_id = row["request_id"]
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
    can_manage = access.can_manage_calculator(conn, row, viewer)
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
        "effectively_agent_discoverable": bool(row.get("agent_discoverable"))
        and agents_flag_on
        and row["status"] == "active",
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
    agents_on = is_feature_enabled(conn, "calculators", viewer)
    authoring_on = agents_on
    ver_rows = conn.execute(
        """
        select * from calculator_def_version
        where calc_id = %s
        order by version desc
        """,
        (calc["calc_id"],),
    ).fetchall()
    active_ver = next(
        (v for v in ver_rows if int(v["version"]) == int(calc["active_version"])),
        ver_rows[0] if ver_rows else None,
    )
    if not active_ver:
        raise HTTPException(404, "calculator version not found")
    doc = (
        active_ver["document"]
        if isinstance(active_ver["document"], dict)
        else json.loads(active_ver["document"])
    )
    model = normalising.load(doc)
    run = model.run()
    test_cases = list(active_ver.get("test_cases") or [])
    _tc, test_results = library_test_cases.validate_and_run_test_cases(model, test_cases)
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
        can_decide, why_not = promotion_stages.can_decide_promotion_stage(conn, row, viewer)
    if row.get("desired_required_for") is None:
        live = conn.execute(
            "select required_for from calculator_def where calc_id = %s", (row.get("target_calc_id"),)
        ).fetchone()
        row = {
            **row,
            "desired_required_for": list((live or {}).get("required_for") or [])
            if row.get("desired_agent_discoverable")
            else [],
        }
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

    doc = (
        row["document_snapshot"]
        if isinstance(row["document_snapshot"], dict)
        else json.loads(row["document_snapshot"])
    )
    model = normalising.load(doc)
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
            old_doc = (
                live_ver["document"]
                if isinstance(live_ver["document"], dict)
                else json.loads(live_ver["document"])
            )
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
    out["diff"] = differences.summarize_calculator_diff(old_doc, doc, old_meta=old_meta, new_meta=new_meta)
    return out
