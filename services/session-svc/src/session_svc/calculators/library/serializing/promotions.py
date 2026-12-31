from __future__ import annotations

import json
from typing import Any

from session_svc.access.permissions import can
from session_svc.calculators import plain_words as words
from session_svc.calculators.library import differences, promotion_stages
from session_svc.calculators.library.serializing.scope_labels import _scope_label
from session_svc.calculators.model import normalising
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.notifications.event_notices.settling import settle_calculator_promotion
from session_svc.notifications.notify import notify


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
