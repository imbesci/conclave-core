from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import psycopg
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.calculators.house import figures
from session_svc.calculators.library import differences, promotion_apply, promotion_stages, text_cleaning
from session_svc.calculators.library.routes.promotion_checks import (
    _check_document_and_tests,
    _check_group_target,
    _check_room_target,
    _load_source_calculator,
)
from session_svc.calculators.library.schemas import PromotionCreateIn
from session_svc.calculators.library.serializing.promotions import _enrich_promotion
from session_svc.calculators.scenarios.storage import _scan_doc_dlp


def _snapshot_approval_stages(
    body: PromotionCreateIn,
    conn,
    target_scope,
    target_space_id,
    target_division_id,
    target_space_row: dict[str, Any] | None,
    policy,
):
    raw_stages = list(policy.get("stages") or [])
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

    policy_allow_self = bool(policy.get("allow_self_approve", False))
    if policy.get("updated_by") == body.actor:
        policy_allow_self = False

    auto_apply = False
    if (
        len(snapped_stages) == 1
        and policy_allow_self
        and promotion_stages.principal_matches_promotion_stage(
            conn,
            body.actor,
            snapped_stages[0],
            {
                "target_scope": target_scope,
                "target_space_id": target_space_id,
                "target_division_id": target_division_id,
            },
        )
    ):
        auto_apply = True
        now_iso = datetime.now(UTC).isoformat()
        snapped_stages[0]["status"] = "approved"
        snapped_stages[0]["decided_by"] = body.actor
        snapped_stages[0]["decided_at"] = now_iso
    return snapped_stages, policy_allow_self, auto_apply


def _finish_request(body: PromotionCreateIn, conn, auto_apply, row) -> dict[str, Any]:
    if auto_apply:
        try:
            applied = promotion_apply.apply_calculator_promotion_in_tx(conn, dict(row), actor=body.actor)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {
            "applied": True,
            "request": _enrich_promotion(conn, applied, viewer=body.actor, include_preview=True),
        }

    promotion_stages.notify_promotion_stage_in_tx(conn, dict(row), reminder=False)
    return {
        "applied": False,
        "request": _enrich_promotion(conn, dict(row), viewer=body.actor, include_preview=True),
    }


def _find_existing_target(
    conn, target_scope, target_space_id, target_group_id, target_division_id, target_slug, target_calc_id
):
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
    return target_slug, target_calc_id, existing_target


def add_promotion_requests_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/calculators/{calc_id}/promotions", status_code=201)
    def create_promotion_request(calc_id: str, body: PromotionCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Submit a frozen calculator snapshot for Temporal multi-stage approval to a broader scope."""
        with db.tx() as conn:
            src, v_divs = _load_source_calculator(calc_id, body, conn)

            if body.request_kind == "enable_discovery":
                if src["scope"] == "personal":
                    raise HTTPException(
                        400, "personal calculators can toggle agent_discoverable directly via PATCH"
                    )
                target_scope = src["scope"]
                target_space_id = src.get("space_id")
                target_group_id = src.get("group_id")
                target_division_id = src.get("division_id")
                target_slug = src["slug"]
                target_calc_id = src["calc_id"]
                desired_disc = True
            else:
                if src["scope"] != "personal" or src["owner_id"] != body.actor:
                    raise HTTPException(
                        403, "only the owner of a personal calculator can submit it for promotion"
                    )
                target_scope = body.target_scope
                target_space_id = body.target_space_id if target_scope == "space" else None
                target_group_id = body.target_group_id if target_scope == "group" else None
                target_division_id = body.target_division_id if target_scope == "division" else None
                target_slug = text_cleaning.normalize_slug(body.target_slug or src["slug"])
                target_calc_id = body.target_calc_id
                desired_disc = bool(body.desired_agent_discoverable)

            target_space_row: dict[str, Any] | None = None
            if target_scope == "space":
                if not target_space_id:
                    raise HTTPException(400, "target_space_id is required when target_scope='space'")
                sp, _ep, _mine = room_scope(conn, target_space_id, body.actor)
                if sp.get("archived_at") is not None:
                    raise HTTPException(409, "target space is archived")
                target_space_row = dict(sp)
            else:
                _check_group_target(body, conn, v_divs, target_scope, target_group_id, target_division_id)

            target_slug, target_calc_id, existing_target = _find_existing_target(
                conn,
                target_scope,
                target_space_id,
                target_group_id,
                target_division_id,
                target_slug,
                target_calc_id,
            )

            request_kind = body.request_kind
            if request_kind == "publish" and existing_target is not None:
                request_kind = "update"

            doc, norm_tests, test_results = _check_document_and_tests(
                conn,
                src,
                target_scope,
                target_space_id,
                target_group_id,
                target_division_id,
                target_slug,
                existing_target,
                request_kind,
            )

            when_to_use = text_cleaning.clean_single_line(
                body.when_to_use if body.when_to_use is not None else src.get("when_to_use") or "", 400
            )
            category = (
                text_cleaning.clean_single_line(
                    body.category if body.category is not None else src.get("category") or "Custom", 60
                )
                or "Custom"
            )
            tags = text_cleaning.clean_tags(
                body.tags if body.tags is not None else list(src.get("tags") or [])
            )
            rationale = text_cleaning.clean_single_line(body.rationale, 1000)
            if body.desired_required_for is not None:
                required_for = figures.clean_figures(body.desired_required_for)
                if required_for and not desired_disc:
                    raise HTTPException(
                        422,
                        "agents must be able to find a calculator that is required; turn on agent discovery as well",
                    )
            else:
                required_for = list((existing_target or {}).get("required_for") or []) if desired_disc else []
            if required_for and all(o["format"] in ("yes_no", "date") for o in doc["outputs"]):
                raise HTTPException(
                    422, "a calculator can only be required for a figure when one of its results is a number"
                )
            if conflict := differences.required_conflict(
                conn,
                scope=target_scope,
                space_id=target_space_id,
                group_id=target_group_id,
                division_id=target_division_id,
                slug=target_slug,
                figures=required_for,
                calc_id=target_calc_id,
            ):
                raise HTTPException(409, conflict)
            _scan_doc_dlp(
                conn, doc, src["title"], src.get("description") or "", when_to_use, rationale, *required_for
            )
            from session_svc.governance.content_guard.normalizing import extract_text_values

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
            _check_room_target(body, conn, src, target_scope, target_group_id, target_space_row, promo_texts)

            _raw, sha = text_cleaning.document_digest(doc)
            policy = promotion_stages.resolve_approval_policy(conn, target_scope, target_division_id)
            snapped_stages, policy_allow_self, auto_apply = _snapshot_approval_stages(
                body, conn, target_scope, target_space_id, target_division_id, target_space_row, policy
            )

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

            return _finish_request(body, conn, auto_apply, row)
