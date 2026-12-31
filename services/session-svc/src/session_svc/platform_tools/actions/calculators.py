from __future__ import annotations

import json
from typing import Annotated, Any, Literal

import psycopg
from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import StringConstraints

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.calculators.library import (
    access,
    feature_checks,
    promotion_stages,
    test_cases,
    text_cleaning,
)
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.storage import _scan_doc_dlp
from session_svc.governance.content_guard.checking import (
    check_text_dlp_global,
    classify_and_check_room_content,
    classify_text_to_label_ids,
    match_group_dlp_patterns,
)
from session_svc.governance.content_guard.normalizing import extract_text_values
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


def _check_group_target(conn, person, v_divs, target_scope, target_group_id, target_division_id) -> None:
    if target_scope == "group":
        if not target_group_id:
            raise HTTPException(400, "target_group_id is required when target_scope='group'")
        if not conn.execute("select 1 from acg_group where group_id = %s", (target_group_id,)).fetchone():
            raise HTTPException(404, "unknown group")
        if target_group_id not in groups_of(conn, person) and not can(conn, person, "calculators.manage"):
            raise HTTPException(403, "you must belong to the target group to promote a calculator to it")
    elif target_scope == "division":
        if not target_division_id:
            raise HTTPException(400, "target_division_id is required when target_scope='division'")
        if not conn.execute(
            "select 1 from division where division_id = %s", (target_division_id,)
        ).fetchone():
            raise HTTPException(404, "unknown division")
        if target_division_id not in v_divs:
            raise HTTPException(403, "you do not have access to the target division")


def _check_room_target(
    conn, person, src, target_scope, target_group_id, target_space_row, promo_texts
) -> None:
    if target_scope == "space" and target_space_row is not None:
        classify_and_check_room_content(
            conn,
            space=target_space_row,
            actor=person,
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
            if not label_set_readable(dlp_lids, viewer_permitted(conn, person)):
                raise HTTPException(403, "This content is restricted and cannot be promoted here.")
            if not (match_group_dlp_patterns(conn, promo_texts) <= {target_group_id}):
                raise HTTPException(403, "This content is restricted and cannot be promoted to this group.")
    else:
        check_text_dlp_global(conn, texts=promo_texts, actor=person)


def _calc_promo_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    a = ask.args
    p_row = access.require_active_human(conn, person)
    target_space_id = plan.get("space_id") if a.target_scope == "space" else None
    feature_checks.require_calculators_enabled(conn, person, space_id=target_space_id)
    feature_checks.require_user_authoring_enabled(conn, person, space_id=target_space_id)
    src = conn.execute(
        """select c.*, v.document, v.document_sha256, v.test_cases
           from calculator_def c
           join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
           where c.calc_id = %s and c.status <> 'archived'""",
        (plan["calc_id"],),
    ).fetchone()
    v_divs = access.viewer_divisions(conn, person, p_row)
    v_mems = access.viewer_space_memberships(conn, person)
    if not src or not access.can_read_calculator(
        conn, dict(src), person, v_divs=v_divs, v_space_memberships=v_mems
    ):
        raise HTTPException(404, "calculator not found")
    if list(src.get("label_ids") or []):
        raise HTTPException(
            422, "calculators carrying restricted data labels cannot be promoted to a shared library"
        )

    if a.request_kind == "enable_discovery":
        if src["scope"] == "personal":
            raise HTTPException(400, "personal calculators can enable discovery directly without promotion")
        target_scope = src["scope"]
        target_space_id = src.get("space_id")
        target_group_id = src.get("group_id")
        target_division_id = src.get("division_id")
        target_slug = src["slug"]
        target_calc_id = src["calc_id"]
        desired_disc = True
    else:
        if src["scope"] != "personal" or src["owner_id"] != person:
            raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
        target_scope = a.target_scope
        target_group_id = a.target_group_id or None if target_scope == "group" else None
        target_division_id = a.target_division_id or None if target_scope == "division" else None
        target_slug = text_cleaning.normalize_slug(a.target_slug or src["slug"])
        target_calc_id = None
        desired_disc = bool(a.desired_agent_discoverable)

    target_space_row = None
    if target_scope == "space":
        if not target_space_id:
            raise HTTPException(400, "target_space_id is required when target_scope='space'")
        sp, _ep, _mine = room_scope(conn, target_space_id, person)
        if sp.get("archived_at") is not None:
            raise HTTPException(409, "target space is archived")
        target_space_row = dict(sp)
    else:
        _check_group_target(conn, person, v_divs, target_scope, target_group_id, target_division_id)

    existing_target = conn.execute(
        """select * from calculator_def
           where scope = %s and slug = %s and status <> 'archived'
             and space_id is not distinct from %s
             and group_id is not distinct from %s
             and division_id is not distinct from %s""",
        (target_scope, target_slug, target_space_id, target_group_id, target_division_id),
    ).fetchone()
    if existing_target and not target_calc_id:
        target_calc_id = existing_target["calc_id"]
    request_kind = (
        "update" if (a.request_kind == "publish" and existing_target is not None) else a.request_kind
    )

    raw_doc = text_cleaning.strip_room_provenance(
        src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
    )
    try:
        doc, _warnings = normalising.normalise(raw_doc)
    except formats.ScenarioProblems as exc:
        raise HTTPException(422, str(exc)) from exc
    model = normalising.load(doc)
    require_tests = target_scope in ("group", "division", "global") and request_kind != "enable_discovery"
    norm_tests, test_results = test_cases.validate_and_run_test_cases(
        model, list(src.get("test_cases") or []), require_non_empty=require_tests
    )
    if not test_results["all_passed"]:
        raise HTTPException(
            422, f"{test_results['failed']} of {test_results['total']} golden test cases failed"
        )

    when_to_use = text_cleaning.clean_single_line(src.get("when_to_use") or "", 400)
    category = text_cleaning.clean_single_line(src.get("category") or "Custom", 60) or "Custom"
    tags = text_cleaning.clean_tags(list(src.get("tags") or []))
    rationale = text_cleaning.clean_single_line(a.rationale, 1000)
    _scan_doc_dlp(conn, doc, src["title"], src.get("description") or "", when_to_use, rationale)
    promo_texts = [
        *extract_text_values(doc),
        src["title"],
        src.get("description") or "",
        when_to_use,
        category,
        rationale,
        *tags,
    ]
    _check_room_target(conn, person, src, target_scope, target_group_id, target_space_row, promo_texts)

    _raw, sha = text_cleaning.document_digest(doc)
    policy = promotion_stages.resolve_approval_policy(conn, target_scope, target_division_id)
    raw_stages = list(policy.get("stages") or [])
    if (
        target_scope == "space"
        and target_space_row
        and target_space_row.get("kind") == "private"
        and policy.get("policy_id") == "cap_default_space"
    ):
        raw_stages = [{"kind": "room_peer", "label": "Room member"}]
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
    req_id = new_id("cpr")
    try:
        row = conn.execute(
            """insert into calculator_promotion_request (
                 request_id, request_kind, source_calc_id, source_version,
                 target_scope, target_space_id, target_group_id, target_division_id,
                 target_slug, target_calc_id, desired_agent_discoverable,
                 title, description, when_to_use, category, tags,
                 document_snapshot, document_sha256, test_cases_snapshot, test_results,
                 rationale, requested_by, stages, current_stage, allow_self_approve,
                 reminder_hours, ttl_hours, status
               )
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                       %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s::jsonb, 0, false, %s, %s, 'pending')
               returning *""",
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
                person,
                json.dumps(snapped_stages),
                int(policy.get("reminder_hours") or 24),
                int(policy.get("ttl_hours") or 168),
            ),
        ).fetchone()
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(
            409, f"a pending promotion request already exists for '{target_slug}' in this scope"
        ) from exc
    promotion_stages.notify_promotion_stage_in_tx(conn, dict(row), reminder=False)
    return (
        "calculator_promotion",
        req_id,
        {"request_id": req_id, "status": "pending", "target_scope": target_scope, "target_slug": target_slug},
    )
