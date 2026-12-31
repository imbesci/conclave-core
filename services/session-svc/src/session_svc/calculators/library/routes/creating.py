from __future__ import annotations

import json
from typing import Any

import psycopg
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.calculators import plain_words as words
from session_svc.calculators.library import access, builtin_sync, feature_checks, test_cases, text_cleaning
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import LibraryCalculatorCreateIn
from session_svc.calculators.library.serializing.library import _serialize_library_detail
from session_svc.calculators.library.serializing.slugs import _unique_personal_slug
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.access import _require_viewer_scenario
from session_svc.calculators.scenarios.storage import _scan_doc_dlp


def _add_scanned_labels(
    conn, actor: str, carried_labels: list[int], doc: dict[str, Any], texts: list[str]
) -> list[int]:
    from session_svc.governance.content_guard.checking import classify_text_to_label_ids
    from session_svc.governance.content_guard.normalizing import extract_text_values

    calc_dlp_lids = classify_text_to_label_ids(
        conn,
        [
            *extract_text_values(doc),
            *texts,
        ],
    )
    if calc_dlp_lids:
        if not label_set_readable(calc_dlp_lids, viewer_permitted(conn, actor)):
            raise HTTPException(403, "This content is restricted and cannot be saved here.")
        carried_labels = sorted(set(carried_labels) | set(calc_dlp_lids))
    return carried_labels


def _insert_calculator_version(
    body: LibraryCalculatorCreateIn, conn, doc, norm_tests, change_note, sha, hl, calc_id
) -> None:
    conn.execute(
        """
                            insert into calculator_def_version (
                              calc_version_id, calc_id, version, document, document_sha256,
                              test_cases, headline, change_note, created_by
                            )
                            values (%s, %s, 1, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s)
                            """,
        (
            new_id("clv"),
            calc_id,
            json.dumps(doc),
            sha,
            json.dumps(norm_tests),
            json.dumps(hl),
            change_note,
            body.actor,
        ),
    )


def _save_personal_calculator(
    body: LibraryCalculatorCreateIn,
    conn,
    origin_calc_id: str | None,
    raw_doc: dict[str, Any],
    inherited_tests: list[dict[str, Any]],
    inherited_when,
    inherited_cat,
    inherited_tags,
    carried_labels: list[int],
) -> dict[str, Any]:
    try:
        doc, warnings = normalising.normalise(raw_doc, saved=body.document is None)
    except formats.ScenarioProblems as exc:
        raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

    model = normalising.load(doc)
    tests_in = body.test_cases if body.test_cases else inherited_tests
    norm_tests, _test_results = test_cases.validate_and_run_test_cases(model, tests_in)

    clean_title = text_cleaning.clean_single_line(doc["title"], 160)
    clean_desc = doc.get("description", "")
    clean_when = text_cleaning.clean_single_line(body.when_to_use or inherited_when, 400)
    clean_cat = text_cleaning.clean_single_line(inherited_cat, 60) or "Custom"
    tags = text_cleaning.clean_tags(inherited_tags)
    change_note = text_cleaning.clean_single_line(body.change_note, 500) or "Initial version"

    _scan_doc_dlp(conn, doc, clean_title, clean_desc, clean_when, change_note)
    texts = [clean_title, clean_desc, clean_when, clean_cat, change_note, *tags]
    carried_labels = _add_scanned_labels(conn, body.actor, carried_labels, doc, texts)

    desired_slug = (
        body.slug.strip() if body.slug and body.slug.strip() else text_cleaning.slugify_title(clean_title)
    )
    _raw, sha = text_cleaning.document_digest(doc)
    hl = words.headline(model)
    calc_id = new_id("clc")
    initial_disc = bool(body.agent_discoverable) if not carried_labels else False

    conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
    calc_row = None
    for attempt in range(5):
        slug = _unique_personal_slug(
            conn, body.actor, desired_slug if attempt == 0 else f"{desired_slug[:40]}-{attempt + 1}"
        )
        try:
            with conn.transaction():
                calc_row = conn.execute(
                    """
                            insert into calculator_def (
                              calc_id, slug, scope, owner_id, label_ids, title, description, when_to_use, category, tags,
                              agent_discoverable, status, active_version, origin_calc_id, is_builtin, created_by, updated_by
                            )
                            values (%s, %s, 'personal', %s, %s, %s, %s, %s, %s, %s, %s, 'active', 1, %s, false, %s, %s)
                            returning *
                            """,
                    (
                        calc_id,
                        slug,
                        body.actor,
                        carried_labels,
                        clean_title,
                        clean_desc,
                        clean_when,
                        clean_cat,
                        tags,
                        initial_disc,
                        origin_calc_id,
                        body.actor,
                        body.actor,
                    ),
                ).fetchone()
                _insert_calculator_version(body, conn, doc, norm_tests, change_note, sha, hl, calc_id)
            break
        except psycopg.errors.UniqueViolation:
            if attempt == 4:
                raise HTTPException(409, f"slug '{desired_slug}' is already taken") from None
    return {
        **_serialize_library_detail(conn, dict(calc_row), viewer=body.actor),
        "warnings": warnings,
    }


def add_creating_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/calculators", status_code=201)
    def create_personal_calculator(body: LibraryCalculatorCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Create a new personal-only calculator (Layer 1: scope='personal', agent_discoverable=false)."""
        sources_given = sum(x is not None for x in (body.document, body.from_calc_id, body.from_scenario_id))
        if sources_given != 1:
            raise HTTPException(400, "provide exactly one of document, from_calc_id, or from_scenario_id")

        with db.tx() as conn:
            person = require_active_human(conn, body.actor)
            feature_checks.require_calculators_enabled(conn, body.actor)
            feature_checks.require_user_authoring_enabled(conn, body.actor)
            builtin_sync.ensure_builtin_library_calculators(conn)

            origin_calc_id: str | None = None
            raw_doc: dict[str, Any]
            inherited_tests: list[dict[str, Any]] = []
            inherited_when = ""
            inherited_cat = body.category
            inherited_tags = list(body.tags)
            carried_labels: list[int] = []

            if body.document is not None:
                raw_doc = text_cleaning.strip_room_provenance(body.document)
            elif body.from_calc_id:
                src = conn.execute(
                    """
                    select c.*, v.document, v.test_cases
                    from calculator_def c
                    join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
                    where c.calc_id = %s and c.status <> 'archived'
                    """,
                    (body.from_calc_id,),
                ).fetchone()
                if not src or not access.can_read_calculator(
                    conn,
                    dict(src),
                    body.actor,
                    v_divs=access.viewer_divisions(conn, body.actor, person),
                    v_space_memberships=access.viewer_space_memberships(conn, body.actor),
                ):
                    raise HTTPException(404, "source calculator not found")
                origin_calc_id = src["calc_id"]
                carried_labels = sorted(set(src.get("label_ids") or []))
                raw_doc = text_cleaning.strip_room_provenance(
                    src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
                )
                inherited_tests = list(src.get("test_cases") or [])
                inherited_when = src.get("when_to_use") or ""
                if body.category == "Custom" and src.get("category"):
                    inherited_cat = src["category"]
                if not inherited_tags and src.get("tags"):
                    inherited_tags = list(src["tags"])
            else:
                sp, _mem, art, _mine = _require_viewer_scenario(conn, body.from_scenario_id or "", body.actor)
                feature_checks.require_calculators_enabled(conn, body.actor, space_id=sp["space_id"])
                feature_checks.require_user_authoring_enabled(conn, body.actor, space_id=sp["space_id"])
                carried_labels = sorted(set(art.get("label_ids") or []))
                raw_doc = text_cleaning.strip_room_provenance(json.loads(art["inline_content"]))

            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            if body.description and body.description.strip():
                raw_doc["description"] = body.description.strip()

            return _save_personal_calculator(
                body,
                conn,
                origin_calc_id,
                raw_doc,
                inherited_tests,
                inherited_when,
                inherited_cat,
                inherited_tags,
                carried_labels,
            )
