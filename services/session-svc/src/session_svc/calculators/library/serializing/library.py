from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException

from session_svc.calculators import plain_words as words
from session_svc.calculators.library import access
from session_svc.calculators.library import test_cases as library_test_cases
from session_svc.calculators.library.serializing.promotions import (
    _PROMO_META_COLUMNS,
    _enrich_promotion,
    _promotion_viewer_access,
)
from session_svc.calculators.library.serializing.scope_labels import _scope_label
from session_svc.calculators.model import normalising
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.features.evaluation import is_feature_enabled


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
