from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException

from session_svc.calculators.library import access, builtin_sync, feature_checks, test_cases, text_cleaning
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.promotion_requests.target import PromotionTarget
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


def _refuse_second_request(conn, target: PromotionTarget) -> None:
    pending = conn.execute(
        """
        select request_id from calculator_promotion_request
        where status = 'pending' and target_scope = %s and target_slug = %s
          and target_space_id is not distinct from %s
          and target_group_id is not distinct from %s
          and target_division_id is not distinct from %s
        limit 1
        """,
        (target.scope, target.slug, *target.owner_ids),
    ).fetchone()
    if pending:
        raise HTTPException(
            409,
            f"a pending promotion request ({pending['request_id']}) already exists for '{target.slug}' in this scope",
        )


def _compare_with_live_tests(
    conn, model, existing: dict[str, Any], new_tests: list[dict[str, Any]], test_results: dict[str, Any]
) -> None:
    """Add how the new version does on the tests of the live one, and which of those tests it drops."""
    live = conn.execute(
        "select test_cases from calculator_def_version where calc_id = %s and version = %s",
        (existing["calc_id"], existing["active_version"]),
    ).fetchone()
    live_tests = list((live or {}).get("test_cases") or [])
    if not live_tests:
        return
    try:
        _cases, live_results = test_cases.validate_and_run_test_cases(model, live_tests)
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
        live_results = {
            "total": len(live_tests),
            "passed": 0,
            "failed": len(live_tests),
            "all_passed": False,
            "incompatible": True,
            "error": detail.get("message") or str(exc.detail),
            "cases": [],
        }
    test_results["existing_target_test_results"] = live_results
    live_names = {t.get("name", "").casefold() for t in live_tests if isinstance(t, dict)}
    new_names = {t.get("name", "").casefold() for t in new_tests if isinstance(t, dict)}
    dropped = sorted(name for name in live_names if name and name not in new_names)
    if dropped:
        test_results["dropped_target_tests"] = dropped


def _check_document_and_tests(
    conn, src, target: PromotionTarget, existing_target: dict[str, Any] | None, request_kind: str
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    _refuse_second_request(conn, target)
    raw_doc = text_cleaning.strip_room_provenance(
        src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
    )
    try:
        doc, _warnings = normalising.normalise(raw_doc)
    except formats.ScenarioProblems as exc:
        raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
    model = normalising.load(doc)
    require_tests = target.scope in ("group", "division", "global") and request_kind != "enable_discovery"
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
        _compare_with_live_tests(conn, model, existing_target, norm_tests, test_results)
    return doc, norm_tests, test_results
