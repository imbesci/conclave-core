from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import HTTPException
from pydantic import StringConstraints

from session_svc.calculators.library import (
    access,
    feature_checks,
    promotion_stages,
    test_cases,
    text_cleaning,
)
from session_svc.calculators.library.promotion_requests.request import PromotionRequest
from session_svc.calculators.library.promotion_requests.stages import stages_to_approve
from session_svc.calculators.library.promotion_requests.target import PromotionTarget
from session_svc.calculators.model import formats, normalising
from session_svc.platform_tools.actions.common import OptShort, ShortStr
from session_svc.platform_tools.making.inputs import Input
from session_svc.platform_tools.making.proposals import Ask, Proposal


class CalcProposePromotionIn(Input):
    calc_id: ShortStr
    target_scope: Literal["space", "group", "division", "global"]
    request_kind: Literal["publish", "update", "enable_discovery"] = "publish"
    target_space_id: OptShort = ""
    target_group_id: OptShort = ""
    target_division_id: OptShort = ""
    target_slug: Annotated[str, StringConstraints(strip_whitespace=True, max_length=48)] = ""
    desired_agent_discoverable: bool = False
    rationale: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)] = ""


def _calc_promo_find(conn, ask: Ask) -> dict:
    a = ask.args
    t_space = a.target_space_id or (ask.space["space_id"] if a.target_scope == "space" else None)
    return {"calc_id": a.calc_id, **({"space_id": t_space} if t_space else {})}


def _calc_promo_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    a = ask.args
    feature_checks.require_calculators_enabled(conn, person, space_id=plan.get("space_id"))
    feature_checks.require_user_authoring_enabled(conn, person, space_id=plan.get("space_id"))
    src = conn.execute(
        "select * from calculator_def where calc_id = %s and status <> 'archived'",
        (plan["calc_id"],),
    ).fetchone()
    if not src:
        raise HTTPException(404, "calculator not found")
    if list(src.get("label_ids") or []):
        raise HTTPException(
            422, "calculators carrying restricted data labels cannot be promoted to a shared library"
        )
    if a.request_kind != "enable_discovery" and (src["scope"] != "personal" or src["owner_id"] != person):
        raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
    return Proposal(
        [
            ("Calculator", src["title"]),
            ("Target scope", a.target_scope),
            ("Agent discoverable", "Yes" if a.desired_agent_discoverable else "No"),
        ],
        f"Submit calculator '{src['title']}' for {a.target_scope} library promotion approval.",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _load_calculator(conn, person: str, person_row, calc_id: str) -> tuple[dict[str, Any], Any]:
    """The calculator with its current document, and the person's divisions."""
    source = conn.execute(
        """select c.*, v.document, v.document_sha256, v.test_cases
           from calculator_def c
           join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
           where c.calc_id = %s and c.status <> 'archived'""",
        (calc_id,),
    ).fetchone()
    divisions = access.viewer_divisions(conn, person, person_row)
    memberships = access.viewer_space_memberships(conn, person)
    if not source or not access.can_read_calculator(
        conn, dict(source), person, v_divs=divisions, v_space_memberships=memberships
    ):
        raise HTTPException(404, "calculator not found")
    if list(source.get("label_ids") or []):
        raise HTTPException(
            422, "calculators carrying restricted data labels cannot be promoted to a shared library"
        )
    return source, divisions


def _chosen_target(
    args: CalcProposePromotionIn, person: str, source: dict[str, Any], space_id: str | None
) -> PromotionTarget:
    if args.request_kind == "enable_discovery":
        if source["scope"] == "personal":
            raise HTTPException(400, "personal calculators can enable discovery directly without promotion")
        return PromotionTarget.of_calculator(source)
    if source["scope"] != "personal" or source["owner_id"] != person:
        raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
    return PromotionTarget(
        scope=args.target_scope,
        slug=text_cleaning.normalize_slug(args.target_slug or source["slug"]),
        space_id=space_id,
        group_id=args.target_group_id or None if args.target_scope == "group" else None,
        division_id=args.target_division_id or None if args.target_scope == "division" else None,
    )


def _checked_document(source: dict[str, Any], scope: str, kind: str):
    """The calculator without what it knew about its room, and how it does on its own tests."""
    stored = source["document"]
    raw = text_cleaning.strip_room_provenance(stored if isinstance(stored, dict) else json.loads(stored))
    try:
        document, _warnings = normalising.normalise(raw)
    except formats.ScenarioProblems as exc:
        raise HTTPException(422, str(exc)) from exc
    tests, results = test_cases.validate_and_run_test_cases(
        normalising.load(document),
        list(source.get("test_cases") or []),
        require_non_empty=scope in ("group", "division", "global") and kind != "enable_discovery",
    )
    if not results["all_passed"]:
        raise HTTPException(422, f"{results['failed']} of {results['total']} golden test cases failed")
    return document, tests, results


def _calc_promo_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person, args = ask.who.principal_id, ask.args
    space_id = plan.get("space_id") if args.target_scope == "space" else None
    person_row = access.require_active_human(conn, person)
    feature_checks.require_calculators_enabled(conn, person, space_id=space_id)
    feature_checks.require_user_authoring_enabled(conn, person, space_id=space_id)
    source, divisions = _load_calculator(conn, person, person_row, plan["calc_id"])
    target = _chosen_target(args, person, source, space_id)
    target.check_access(conn, person, divisions)
    existing = target.find_existing(conn)
    kind = "update" if args.request_kind == "publish" and existing is not None else args.request_kind
    document, tests, test_results = _checked_document(source, target.scope, kind)

    clean = text_cleaning.clean_single_line
    request = PromotionRequest(
        kind=kind,
        source=source,
        target=target,
        is_discoverable=args.request_kind == "enable_discovery" or bool(args.desired_agent_discoverable),
        document=document,
        test_cases=tests,
        test_results=test_results,
        when_to_use=clean(source.get("when_to_use") or "", 400),
        category=clean(source.get("category") or "Custom", 60) or "Custom",
        tags=text_cleaning.clean_tags(list(source.get("tags") or [])),
        rationale=clean(args.rationale, 1000),
    )
    request.scan_for_restricted_words(conn)
    request.check_texts(conn, person)
    policy = promotion_stages.resolve_approval_policy(conn, target.scope, target.division_id)
    row = request.save(conn, person, policy, stages_to_approve(policy, target))
    promotion_stages.notify_promotion_stage_in_tx(conn, dict(row), reminder=False)
    return (
        "calculator_promotion",
        row["request_id"],
        {
            "request_id": row["request_id"],
            "status": "pending",
            "target_scope": target.scope,
            "target_slug": target.slug,
        },
    )
