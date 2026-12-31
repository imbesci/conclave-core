from __future__ import annotations

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.calculators.house import figures
from session_svc.calculators.library import access, differences, feature_checks, test_cases, text_cleaning
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import LibraryCalculatorPatchIn
from session_svc.calculators.scenarios.storage import _scan_doc_dlp


def _load_editable_calculator(calc_id: str, body: LibraryCalculatorPatchIn, conn):
    person = require_active_human(conn, body.actor)
    feature_checks.require_calculators_enabled(conn, body.actor)
    calc = conn.execute("select * from calculator_def where calc_id = %s for update", (calc_id,)).fetchone()
    if not calc or not access.can_read_calculator(
        conn,
        dict(calc),
        body.actor,
        v_divs=access.viewer_divisions(conn, body.actor, person),
        v_space_memberships=access.viewer_space_memberships(conn, body.actor),
    ):
        raise HTTPException(404, "calculator not found")
    if calc["scope"] == "space" and calc.get("space_id"):
        feature_checks.require_calculators_enabled(conn, body.actor, space_id=calc["space_id"])
    if not access.can_manage_calculator(conn, dict(calc), body.actor):
        raise HTTPException(403, "not authorized to modify this calculator")

    is_personal = calc["scope"] == "personal"

    if not is_personal and body.agent_discoverable is True and not calc["agent_discoverable"]:
        raise HTTPException(
            409,
            "Enabling agent discovery on a shared calculator requires approval. Submit a promotion request with request_kind='enable_discovery'.",
        )

    if not is_personal and bool(calc["agent_discoverable"]):
        meta_fields_changed = (
            (body.title is not None and text_cleaning.clean_single_line(body.title, 160) != calc["title"])
            or (
                body.description is not None
                and body.description.strip()[:1000] != (calc["description"] or "")
            )
            or (
                body.when_to_use is not None
                and text_cleaning.clean_single_line(body.when_to_use, 400) != (calc["when_to_use"] or "")
            )
            or (
                body.category is not None
                and (text_cleaning.clean_single_line(body.category, 60) or "Custom")
                != (calc["category"] or "Custom")
            )
            or (body.tags is not None and text_cleaning.clean_tags(body.tags) != list(calc["tags"] or []))
        )
        if meta_fields_changed:
            raise HTTPException(
                409,
                "Agent-facing metadata on a discoverable shared calculator is frozen. Pause discovery first or submit an update promotion request for approval.",
            )

    next_slug = calc["slug"]
    if body.slug is not None:
        if not is_personal:
            raise HTTPException(400, "slug of a shared calculator cannot be renamed directly")
        next_slug = text_cleaning.normalize_slug(body.slug)
        clash = conn.execute(
            """
                    select 1 from calculator_def
                    where scope = 'personal' and owner_id = %s and slug = %s and status <> 'archived' and calc_id <> %s
                    """,
            (body.actor, next_slug, calc_id),
        ).fetchone()
        if clash:
            raise HTTPException(409, f"you already have a personal calculator with slug '{next_slug}'")
    return calc, is_personal, next_slug


def _check_new_details(
    calc_id: str,
    body: LibraryCalculatorPatchIn,
    conn,
    calc,
    is_personal,
    next_slug,
    next_title,
    next_desc,
    next_when,
    next_cat,
):
    next_tags = text_cleaning.clean_tags(body.tags) if body.tags is not None else list(calc["tags"] or [])
    next_disc = (
        bool(body.agent_discoverable)
        if body.agent_discoverable is not None
        else bool(calc["agent_discoverable"])
    )
    next_status = body.status if body.status is not None else calc["status"]
    next_required = list(calc["required_for"] or [])
    if body.required_for is not None:
        wanted = figures.clean_figures(body.required_for)
        if wanted and is_personal:
            raise HTTPException(400, "a personal calculator can't be required; share it for approval first")
        if {test_cases.figure_key(n) for n in wanted} - {test_cases.figure_key(n) for n in next_required}:
            raise HTTPException(
                409,
                "Making a shared calculator required for a figure needs approval. Submit a promotion request with request_kind='enable_discovery'.",
            )
        next_required = wanted
    back = next_status == "active" and calc["status"] != "active" and next_disc
    if (
        back
        and next_required
        and (
            conflict := differences.required_conflict(
                conn,
                scope=calc["scope"],
                space_id=calc["space_id"],
                group_id=calc["group_id"],
                division_id=calc["division_id"],
                slug=next_slug,
                figures=next_required,
                calc_id=calc_id,
            )
        )
    ):
        raise HTTPException(409, conflict)

    _scan_doc_dlp(conn, {}, next_title, next_desc, next_when, next_cat)
    from session_svc.governance.content_guard.checking import (
        check_text_dlp_global,
        classify_and_check_room_content,
        classify_text_to_label_ids,
        match_group_dlp_patterns,
    )

    patch_texts = [next_title, next_desc, next_when, next_cat, *next_tags]
    patch_extra_lids: list[int] = []
    if is_personal:
        dlp_lids = classify_text_to_label_ids(conn, patch_texts)
        if dlp_lids:
            if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                raise HTTPException(403, "This content is restricted and cannot be saved here.")
            patch_extra_lids = dlp_lids
    elif calc["scope"] == "space" and calc.get("space_id"):
        sp_row = conn.execute("select * from space where space_id = %s", (calc["space_id"],)).fetchone()
        if sp_row:
            patch_extra_lids = classify_and_check_room_content(
                conn,
                space=sp_row,
                actor=body.actor,
                texts=patch_texts,
                existing_label_ids=calc.get("label_ids") or [],
                epoch=int(sp_row["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
            )
    elif calc["scope"] == "group" and calc.get("group_id"):
        dlp_lids = classify_text_to_label_ids(conn, patch_texts)
        if dlp_lids:
            if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                raise HTTPException(403, "This content is restricted and cannot be saved here.")
            matched = match_group_dlp_patterns(conn, patch_texts)
            if not (matched <= {calc["group_id"]}):
                raise HTTPException(403, "This content is restricted and cannot be saved in this scope.")
            patch_extra_lids = dlp_lids
    else:
        check_text_dlp_global(conn, texts=patch_texts, actor=body.actor)
    return next_tags, next_disc, next_status, next_required, patch_extra_lids
