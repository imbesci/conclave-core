from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException

from session_svc.calculators.house import figures
from session_svc.calculators.library import differences, promotion_apply, promotion_stages, text_cleaning
from session_svc.calculators.library.promotion_requests.checks import (
    _check_document_and_tests,
    _load_source_calculator,
)
from session_svc.calculators.library.promotion_requests.request import PromotionRequest
from session_svc.calculators.library.promotion_requests.stages import stages_to_approve
from session_svc.calculators.library.promotion_requests.target import PromotionTarget
from session_svc.calculators.library.schemas import PromotionCreateIn
from session_svc.calculators.library.serializing.promotions import _enrich_promotion


def _chosen_target(body: PromotionCreateIn, source: dict[str, Any]) -> PromotionTarget:
    if body.request_kind == "enable_discovery":
        if source["scope"] == "personal":
            raise HTTPException(400, "personal calculators can toggle agent_discoverable directly via PATCH")
        return PromotionTarget.of_calculator(source)
    if source["scope"] != "personal" or source["owner_id"] != body.actor:
        raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
    return PromotionTarget(
        scope=body.target_scope,
        slug=text_cleaning.normalize_slug(body.target_slug or source["slug"]),
        space_id=body.target_space_id if body.target_scope == "space" else None,
        group_id=body.target_group_id if body.target_scope == "group" else None,
        division_id=body.target_division_id if body.target_scope == "division" else None,
        calc_id=body.target_calc_id,
    )


def _described_request(
    body: PromotionCreateIn, source: dict[str, Any], target: PromotionTarget, kind: str, checked
) -> PromotionRequest:
    """The request with the words that the person gave, or else those of the calculator itself."""

    def given_or_own(field: str, default: Any) -> Any:
        given = getattr(body, field)
        return given if given is not None else source.get(field) or default

    document, tests, test_results = checked
    clean = text_cleaning.clean_single_line
    return PromotionRequest(
        kind=kind,
        source=source,
        target=target,
        is_discoverable=body.request_kind == "enable_discovery" or bool(body.desired_agent_discoverable),
        document=document,
        test_cases=tests,
        test_results=test_results,
        when_to_use=clean(given_or_own("when_to_use", ""), 400),
        category=clean(given_or_own("category", "Custom"), 60) or "Custom",
        tags=text_cleaning.clean_tags(list(given_or_own("tags", []))),
        rationale=clean(body.rationale, 1000),
        changes_required_for=body.desired_required_for is not None,
    )


def _set_required_figures(
    conn, body: PromotionCreateIn, request: PromotionRequest, existing: dict[str, Any] | None
) -> None:
    """Settle the figures for which agents will have to use this calculator."""
    if request.changes_required_for:
        request.required_for = figures.clean_figures(body.desired_required_for)
        if request.required_for and not request.is_discoverable:
            raise HTTPException(
                422,
                "agents must be able to find a calculator that is required; turn on agent discovery as well",
            )
    elif request.is_discoverable:
        request.required_for = list((existing or {}).get("required_for") or [])
    has_number = any(output["format"] not in ("yes_no", "date") for output in request.document["outputs"])
    if request.required_for and not has_number:
        raise HTTPException(
            422, "a calculator can only be required for a figure when one of its results is a number"
        )
    target = request.target
    conflict = differences.required_conflict(
        conn,
        scope=target.scope,
        space_id=target.space_id,
        group_id=target.group_id,
        division_id=target.division_id,
        slug=target.slug,
        figures=request.required_for,
        calc_id=target.calc_id,
    )
    if conflict:
        raise HTTPException(409, conflict)


def _approve_own_request(
    conn, person: str, target: PromotionTarget, stages: list[dict[str, Any]], allow_self_approve: bool
) -> bool:
    """Approve the only stage at once when the person who asks is also the one who decides."""
    if len(stages) != 1 or not allow_self_approve:
        return False
    where = {
        "target_scope": target.scope,
        "target_space_id": target.space_id,
        "target_division_id": target.division_id,
    }
    if not promotion_stages.principal_matches_promotion_stage(conn, person, stages[0], where):
        return False
    stages[0].update(status="approved", decided_by=person, decided_at=datetime.now(UTC).isoformat())
    return True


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


def submit_promotion(conn, calc_id: str, body: PromotionCreateIn) -> dict[str, Any]:
    source, divisions = _load_source_calculator(calc_id, body, conn)
    target = _chosen_target(body, source)
    target.check_access(conn, body.actor, divisions)
    existing = target.find_existing(conn)
    kind = "update" if body.request_kind == "publish" and existing is not None else body.request_kind
    checked = _check_document_and_tests(conn, source, target, existing, kind)
    request = _described_request(body, source, target, kind, checked)
    _set_required_figures(conn, body, request, existing)
    request.scan_for_restricted_words(conn)
    request.check_texts(conn, body.actor)

    policy = promotion_stages.resolve_approval_policy(conn, target.scope, target.division_id)
    stages = stages_to_approve(policy, target)
    if not stages:
        raise HTTPException(400, "approval policy must have at least one stage")
    allow_self_approve = (
        bool(policy.get("allow_self_approve", False)) and policy.get("updated_by") != body.actor
    )
    is_approved = _approve_own_request(conn, body.actor, target, stages, allow_self_approve)
    conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
    row = request.save(
        conn, body.actor, policy, stages, allow_self_approve=allow_self_approve, is_approved=is_approved
    )
    return _finish_request(body, conn, is_approved, row)
