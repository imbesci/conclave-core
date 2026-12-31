from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.calculators.library import access, builtin_sync, feature_checks, test_cases, text_cleaning
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import PromotionCreateIn
from session_svc.calculators.model import formats, normalising


def _load_source_calculator(calc_id: str, body: PromotionCreateIn, conn):
    person = require_active_human(conn, body.actor)
    feature_checks.require_calculators_enabled(conn, body.actor, space_id=body.target_space_id)
    feature_checks.require_user_authoring_enabled(conn, body.actor, space_id=body.target_space_id)
    builtin_sync.ensure_builtin_library_calculators(conn)

    src = conn.execute(
        """
                select c.*, v.document, v.document_sha256, v.test_cases
                from calculator_def c
                join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
                where c.calc_id = %s and c.status <> 'archived'
                """,
        (calc_id,),
    ).fetchone()
    v_divs = access.viewer_divisions(conn, body.actor, person)
    v_space_mems = access.viewer_space_memberships(conn, body.actor)
    if not src or not access.can_read_calculator(
        conn, dict(src), body.actor, v_divs=v_divs, v_space_memberships=v_space_mems
    ):
        raise HTTPException(404, "calculator not found")
    if list(src.get("label_ids") or []):
        raise HTTPException(
            422,
            "This calculator was copied from a restricted room calculator carrying data labels and cannot be promoted to a shared library. Recreate the methodology with generic placeholder defaults.",
        )
    return src, v_divs


def _check_group_target(
    body: PromotionCreateIn, conn, v_divs, target_scope, target_group_id, target_division_id
) -> None:
    if target_scope == "group":
        if not target_group_id:
            raise HTTPException(400, "target_group_id is required when target_scope='group'")
        if not conn.execute("select 1 from acg_group where group_id = %s", (target_group_id,)).fetchone():
            raise HTTPException(404, "unknown group")
        if target_group_id not in groups_of(conn, body.actor) and not can(
            conn, body.actor, "calculators.manage"
        ):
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


def _check_document_and_tests(
    conn,
    src,
    target_scope,
    target_space_id,
    target_group_id,
    target_division_id,
    target_slug,
    existing_target,
    request_kind,
):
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

    raw_doc = text_cleaning.strip_room_provenance(
        src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
    )
    try:
        doc, _warnings = normalising.normalise(raw_doc)
    except formats.ScenarioProblems as exc:
        raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
    model = normalising.load(doc)
    require_tests = target_scope in ("group", "division", "global") and request_kind != "enable_discovery"
    norm_tests, test_results = test_cases.validate_and_run_test_cases(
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

    if existing_target is not None and request_kind == "update":
        live_ver = conn.execute(
            "select test_cases from calculator_def_version where calc_id = %s and version = %s",
            (existing_target["calc_id"], existing_target["active_version"]),
        ).fetchone()
        old_tests = list((live_ver or {}).get("test_cases") or [])
        if old_tests:
            try:
                _otc, old_res = test_cases.validate_and_run_test_cases(model, old_tests)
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
    return doc, norm_tests, test_results


def _check_room_target(
    body: PromotionCreateIn,
    conn,
    src,
    target_scope,
    target_group_id,
    target_space_row: dict[str, Any] | None,
    promo_texts,
) -> None:
    from session_svc.governance.content_guard.checking import (
        check_text_dlp_global,
        classify_and_check_room_content,
        classify_text_to_label_ids,
        match_group_dlp_patterns,
    )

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
