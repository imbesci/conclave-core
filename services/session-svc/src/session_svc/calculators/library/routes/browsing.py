from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_policy import groups_of
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.calculators import plain_words as words
from session_svc.calculators.library import access, builtin_sync, feature_checks, test_cases, text_cleaning
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import CalculatorValidateIn
from session_svc.calculators.library.serializing.library import _serialize_library_summary
from session_svc.calculators.library.serializing.scope_labels import _batch_scope_label_maps
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.features.evaluation import is_feature_enabled


def _load_library_rows(viewer: str, include_archived: bool, conn, v_divs, v_groups, v_spaces, can_manage_any):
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
    return rows, pending_by_calc


def _list_library_calculators(
    viewer: str,
    scope: str | None,
    q: str | None,
    agent_discoverable: bool | None,
    include_archived: bool,
    db: Database,
) -> dict[str, Any]:
    with db.tx() as conn:
        person = require_active_human(conn, viewer)
        feature_checks.require_calculators_enabled(conn, viewer)
        builtin_sync.ensure_builtin_library_calculators(conn)
        v_divs = access.viewer_divisions(conn, viewer, person)
        v_groups = set(groups_of(conn, viewer))
        v_space_mems = access.viewer_space_memberships(conn, viewer)
        v_spaces = set(v_space_mems.keys())
        agents_on = is_feature_enabled(conn, "calculators", viewer)
        authoring_on = agents_on
        can_manage_any = can(conn, viewer, "calculators.manage")

        rows, pending_by_calc = _load_library_rows(
            viewer, include_archived, conn, v_divs, v_groups, v_spaces, can_manage_any
        )

        filtered_rows: list[dict[str, Any]] = []
        needle = (q or "").strip().casefold()
        for r in rows:
            rd = dict(r)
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


def _list_calculator_targets(viewer: str, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        person = require_active_human(conn, viewer)
        feature_checks.require_calculators_enabled(conn, viewer)
        v_divs = access.viewer_divisions(conn, viewer, person)
        v_groups = set(groups_of(conn, viewer))
        divisions = conn.execute(
            "select division_id, display_name as name from division where division_id = any(%s::text[]) order by display_name",
            (sorted(v_divs),),
        ).fetchall()
        groups = conn.execute(
            "select group_id, display_name from acg_group where group_id = any(%s::text[]) order by display_name",
            (sorted(v_groups),),
        ).fetchall()
        calcs_on = is_feature_enabled(conn, "calculators", viewer)
        return {
            "agents_enabled": calcs_on,
            "user_authoring_enabled": calcs_on,
            "divisions": [dict(d) for d in divisions],
            "groups": [dict(g) for g in groups],
        }


def _validate_calculator_draft(body: CalculatorValidateIn, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        require_active_human(conn, body.actor)
        feature_checks.require_calculators_enabled(conn, body.actor)
        raw_doc = text_cleaning.strip_room_provenance(body.document)
        try:
            doc, warnings = normalising.normalise(raw_doc)
        except formats.ScenarioProblems as exc:
            return {"valid": False, "problems": exc.problems, "warnings": []}
        model = normalising.load(doc)
        try:
            _tc, test_results = test_cases.validate_and_run_test_cases(model, body.test_cases)
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, dict) else {"problems": [str(exc.detail)]}
            return {
                "valid": False,
                "problems": detail.get("problems") or [str(exc.detail)],
                "warnings": warnings,
            }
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


def add_browsing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/calculators")
    def list_library_calculators(
        viewer: str,
        scope: str | None = None,
        q: str | None = None,
        agent_discoverable: bool | None = None,
        include_archived: bool = False,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        return _list_library_calculators(viewer, scope, q, agent_discoverable, include_archived, db)

    @router.get("/v1/calculators/targets")
    def list_calculator_targets(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """M10: Lightweight endpoint returning eligible promotion targets and feature flags without loading library docs."""
        return _list_calculator_targets(viewer, db)

    @router.post("/v1/calculators/validate")
    def validate_calculator_draft(body: CalculatorValidateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Dry-run validation + plain-English workings + test-case evaluation for the visual builder."""
        return _validate_calculator_draft(body, db)
