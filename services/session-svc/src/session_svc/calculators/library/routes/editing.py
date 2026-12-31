from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

import psycopg
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.calculators import plain_words as words
from session_svc.calculators.house import figures
from session_svc.calculators.library import (
    access,
    builtin_sync,
    differences,
    feature_checks,
    test_cases,
    text_cleaning,
)
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import (
    CalculatorInstantiateIn,
    LibraryCalculatorPatchIn,
    LibraryCalculatorVersionIn,
)
from session_svc.calculators.library.serializing.library import _serialize_library_detail
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.access import _require_viewer_space
from session_svc.calculators.scenarios.serializing import _serialize_scenario, _visible_versions
from session_svc.calculators.scenarios.storage import _insert_scenario_version, _scan_doc_dlp
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.spaces.membership.lookups import _principal


def add_editing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/calculators/{calc_id}")
    def get_library_calculator(calc_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, viewer)
            feature_checks.require_calculators_enabled(conn, viewer)
            builtin_sync.ensure_builtin_library_calculators(conn)
            calc = conn.execute("select * from calculator_def where calc_id = %s", (calc_id,)).fetchone()
            if not calc or not access.can_read_calculator(
                conn,
                dict(calc),
                viewer,
                v_divs=access.viewer_divisions(conn, viewer, person),
                v_space_memberships=access.viewer_space_memberships(conn, viewer),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] == "space" and calc.get("space_id"):
                feature_checks.require_calculators_enabled(conn, viewer, space_id=calc["space_id"])
            return _serialize_library_detail(conn, dict(calc), viewer=viewer)

    @router.patch("/v1/calculators/{calc_id}")
    def patch_library_calculator(
        calc_id: str, body: LibraryCalculatorPatchIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            feature_checks.require_calculators_enabled(conn, body.actor)
            calc = conn.execute(
                "select * from calculator_def where calc_id = %s for update", (calc_id,)
            ).fetchone()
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
                    (
                        body.title is not None
                        and text_cleaning.clean_single_line(body.title, 160) != calc["title"]
                    )
                    or (
                        body.description is not None
                        and body.description.strip()[:1000] != (calc["description"] or "")
                    )
                    or (
                        body.when_to_use is not None
                        and text_cleaning.clean_single_line(body.when_to_use, 400)
                        != (calc["when_to_use"] or "")
                    )
                    or (
                        body.category is not None
                        and (text_cleaning.clean_single_line(body.category, 60) or "Custom")
                        != (calc["category"] or "Custom")
                    )
                    or (
                        body.tags is not None
                        and text_cleaning.clean_tags(body.tags) != list(calc["tags"] or [])
                    )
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
                    raise HTTPException(
                        409, f"you already have a personal calculator with slug '{next_slug}'"
                    )

            next_title = (
                text_cleaning.clean_single_line(body.title, 160) if body.title is not None else calc["title"]
            )
            if not next_title:
                raise HTTPException(400, "title cannot be blank")
            next_desc = (
                body.description.strip()[:1000] if body.description is not None else calc["description"]
            )
            next_when = (
                text_cleaning.clean_single_line(body.when_to_use, 400)
                if body.when_to_use is not None
                else calc["when_to_use"]
            )
            next_cat = (
                text_cleaning.clean_single_line(body.category, 60)
                if body.category is not None
                else calc["category"]
            )
            next_tags = (
                text_cleaning.clean_tags(body.tags) if body.tags is not None else list(calc["tags"] or [])
            )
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
                    raise HTTPException(
                        400, "a personal calculator can't be required; share it for approval first"
                    )
                if {test_cases.figure_key(n) for n in wanted} - {
                    test_cases.figure_key(n) for n in next_required
                }:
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
                sp_row = conn.execute(
                    "select * from space where space_id = %s", (calc["space_id"],)
                ).fetchone()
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
                        raise HTTPException(
                            403, "This content is restricted and cannot be saved in this scope."
                        )
                    patch_extra_lids = dlp_lids
            else:
                check_text_dlp_global(conn, texts=patch_texts, actor=body.actor)

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            try:
                updated = conn.execute(
                    """
                    update calculator_def
                    set slug = %s, title = %s, description = %s, when_to_use = %s, category = %s,
                        tags = %s, agent_discoverable = %s, required_for = %s, status = %s, updated_by = %s,
                        label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                     from unnest(calculator_def.label_ids || %s::int[]) as x),
                        updated_at = now()
                    where calc_id = %s
                    returning *
                    """,
                    (
                        next_slug,
                        next_title,
                        next_desc,
                        next_when,
                        next_cat or "Custom",
                        next_tags,
                        next_disc,
                        next_required,
                        next_status,
                        body.actor,
                        patch_extra_lids,
                        calc_id,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as exc:
                raise HTTPException(
                    409, f"slug '{next_slug}' is already in use by another active calculator"
                ) from exc
            return _serialize_library_detail(conn, dict(updated), viewer=body.actor)

    @router.post("/v1/calculators/{calc_id}/versions", status_code=201)
    def save_personal_calculator_version(
        calc_id: str, body: LibraryCalculatorVersionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Save a new version on a personal calculator (atomically with optional metadata; shared calcs update via approval)."""
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            feature_checks.require_calculators_enabled(conn, body.actor)
            feature_checks.require_user_authoring_enabled(conn, body.actor)
            calc = conn.execute(
                "select * from calculator_def where calc_id = %s for update", (calc_id,)
            ).fetchone()
            if not calc or not access.can_read_calculator(
                conn,
                dict(calc),
                body.actor,
                v_divs=access.viewer_divisions(conn, body.actor, person),
                v_space_memberships=access.viewer_space_memberships(conn, body.actor),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] != "personal":
                raise HTTPException(
                    409,
                    "Shared calculators cannot be edited in place. Fork to My Calculators and submit an update promotion request for approval.",
                )

            raw_doc = text_cleaning.strip_room_provenance(body.document)
            try:
                doc, warnings = normalising.normalise(raw_doc)
            except formats.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            model = normalising.load(doc)

            if body.test_cases is not None:
                norm_tests, _res = test_cases.validate_and_run_test_cases(model, body.test_cases)
            else:
                prev_ver = conn.execute(
                    "select test_cases from calculator_def_version where calc_id = %s and version = %s",
                    (calc_id, calc["active_version"]),
                ).fetchone()
                prev_tests = list((prev_ver or {}).get("test_cases") or [])
                norm_tests, _res = test_cases.validate_and_run_test_cases(model, prev_tests)

            next_slug = calc["slug"]
            if body.slug is not None:
                next_slug = text_cleaning.normalize_slug(body.slug)
                if next_slug != calc["slug"]:
                    clash = conn.execute(
                        """
                        select 1 from calculator_def
                        where scope = 'personal' and owner_id = %s and slug = %s and status <> 'archived' and calc_id <> %s
                        """,
                        (body.actor, next_slug, calc_id),
                    ).fetchone()
                    if clash:
                        raise HTTPException(
                            409, f"you already have a personal calculator with slug '{next_slug}'"
                        )

            next_when = (
                text_cleaning.clean_single_line(body.when_to_use, 400)
                if body.when_to_use is not None
                else calc["when_to_use"]
            )
            next_cat = (
                (text_cleaning.clean_single_line(body.category, 60) or "Custom")
                if body.category is not None
                else calc["category"]
            )
            next_tags = (
                text_cleaning.clean_tags(body.tags) if body.tags is not None else list(calc["tags"] or [])
            )
            next_disc = (
                bool(body.agent_discoverable)
                if body.agent_discoverable is not None
                else bool(calc["agent_discoverable"])
            )
            change_note = text_cleaning.clean_single_line(body.change_note, 500)
            _scan_doc_dlp(conn, doc, change_note, next_when, next_cat)
            from session_svc.governance.content_guard.checking import classify_text_to_label_ids
            from session_svc.governance.content_guard.normalizing import extract_text_values

            ver_dlp_lids = classify_text_to_label_ids(
                conn, [*extract_text_values(doc), change_note, next_when, next_cat, *next_tags]
            )
            if ver_dlp_lids:
                if not label_set_readable(ver_dlp_lids, viewer_permitted(conn, body.actor)):
                    raise HTTPException(403, "This content is restricted and cannot be saved here.")
                conn.execute(
                    """update calculator_def
                       set label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                        from unnest(calculator_def.label_ids || %s::int[]) as x)
                       where calc_id = %s""",
                    (ver_dlp_lids, calc_id),
                )

            top = conn.execute(
                "select coalesce(max(version), 0) as v from calculator_def_version where calc_id = %s",
                (calc_id,),
            ).fetchone()
            next_ver = int(top["v"] or 0) + 1
            _raw, sha = text_cleaning.document_digest(doc)
            hl = words.headline(model)

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, created_by
                )
                values (%s, %s, %s, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s)
                """,
                (
                    new_id("clv"),
                    calc_id,
                    next_ver,
                    json.dumps(doc),
                    sha,
                    json.dumps(norm_tests),
                    json.dumps(hl),
                    change_note,
                    body.actor,
                ),
            )
            try:
                updated = conn.execute(
                    """
                    update calculator_def
                    set slug = %s, title = %s, description = %s, when_to_use = %s, category = %s,
                        tags = %s, agent_discoverable = %s, active_version = %s, updated_by = %s, updated_at = now()
                    where calc_id = %s
                    returning *
                    """,
                    (
                        next_slug,
                        text_cleaning.clean_single_line(doc["title"], 160),
                        doc.get("description", ""),
                        next_when,
                        next_cat,
                        next_tags,
                        next_disc,
                        next_ver,
                        body.actor,
                        calc_id,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as exc:
                raise HTTPException(409, f"slug '{next_slug}' is already in use") from exc
            return {**_serialize_library_detail(conn, dict(updated), viewer=body.actor), "warnings": warnings}

    @router.delete("/v1/calculators/{calc_id}")
    def archive_library_calculator(calc_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = require_active_human(conn, actor)
            feature_checks.require_calculators_enabled(conn, actor)
            calc = conn.execute(
                "select * from calculator_def where calc_id = %s for update", (calc_id,)
            ).fetchone()
            if not calc or not access.can_read_calculator(
                conn,
                dict(calc),
                actor,
                v_divs=access.viewer_divisions(conn, actor, person),
                v_space_memberships=access.viewer_space_memberships(conn, actor),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] == "space" and calc.get("space_id"):
                feature_checks.require_calculators_enabled(conn, actor, space_id=calc["space_id"])
            if not access.can_manage_calculator(conn, dict(calc), actor):
                raise HTTPException(403, "not authorized to archive this calculator")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """
                update calculator_def
                set status = 'archived', agent_discoverable = false, updated_by = %s, updated_at = now()
                where calc_id = %s
                """,
                (actor, calc_id),
            )
            return {"archived": True, "calc_id": calc_id}

    @router.post("/v1/calculators/{calc_id}/instantiate", status_code=201)
    def instantiate_library_calculator(
        calc_id: str, body: CalculatorInstantiateIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Instantiate any visible library calculator into a room (allowed whenever `calculators` is ON; personal requires authoring ON)."""
        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            feature_checks.require_calculators_enabled(conn, body.actor, space_id=body.space_id)
            builtin_sync.ensure_builtin_library_calculators(conn)
            calc = conn.execute(
                """
                select c.*, v.document, v.document_sha256
                from calculator_def c
                join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
                where c.calc_id = %s and c.status <> 'archived'
                """,
                (calc_id,),
            ).fetchone()
            if not calc or not access.can_read_calculator(
                conn,
                dict(calc),
                body.actor,
                v_divs=access.viewer_divisions(conn, body.actor, person),
                v_space_memberships=access.viewer_space_memberships(conn, body.actor),
            ):
                raise HTTPException(404, "calculator not found")
            if calc["scope"] == "personal":
                feature_checks.require_user_authoring_enabled(conn, body.actor, space_id=body.space_id)
            space, mem, mine = _require_viewer_space(conn, body.space_id, body.actor)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "this session is archived")
            raw_doc = deepcopy(
                calc["document"] if isinstance(calc["document"], dict) else json.loads(calc["document"])
            )
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            doc, warnings = normalising.normalise(raw_doc, saved=True)
            model = normalising.load(doc)
            _scan_doc_dlp(conn, doc)
            calc_labels = list(calc.get("label_ids") or [])
            lids = sorted(set(_division_upload_labels(conn, space)) | set(calc_labels))
            if not label_set_readable(lids, mine):
                raise HTTPException(
                    403, "you can't create a calculator in this space with your current access"
                )
            if calc_labels:
                from session_svc.spaces.membership import epoch_info

                ep = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
                ep_permitted = set((ep or {}).get("permitted_label_ids") or [])
                if not set(calc_labels).issubset(ep_permitted):
                    raise HTTPException(
                        403,
                        "this calculator carries restricted data labels that are not permitted in the destination room",
                    )
            actor = _principal(conn, body.actor)
            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=int(space["current_epoch"]),
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=body.actor,
                actor_name=actor.get("display_name") or body.actor,
                uploaded_by=body.actor,
                template_id=calc["slug"],
                extra_meta={
                    "library_calc_id": calc["calc_id"],
                    "library_version": int(calc["active_version"]),
                    "library_sha256": calc["document_sha256"],
                },
                post_message=body.post_message,
            )
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return {
                **_serialize_scenario(conn, space, art, versions, viewer=body.actor),
                "warnings": warnings,
            }
