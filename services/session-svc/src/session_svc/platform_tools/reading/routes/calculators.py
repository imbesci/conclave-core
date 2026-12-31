from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import APIRouter, HTTPException

from session_svc.calculators.library import text_cleaning
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.templates.catalog import list_templates as list_scenario_templates
from session_svc.calculators.workbook.layout import workbook
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.governance.content_guard.checking import classify_text_to_label_ids
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.platform_tools.reading.common import _call_edge, _require_task_tool
from session_svc.platform_tools.reading.schemas import SavePersonalCalcIn
from session_svc.platform_tools.task_access import check_person
from session_svc.spaces.membership.task_context import _context_label_set


def add_calculators_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/scenario-templates")
    def list_scenario_templates_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_task_tool(conn, task_id, "scenarios.templates")
        items = [
            {
                "id": t["template_id"],
                "title": t["title"],
                "category": t.get("category", ""),
                "summary": t.get("summary", ""),
                "description": t.get("description", ""),
                "headline": t.get("headline", ""),
                "document": t["document"],
            }
            for t in list_scenario_templates()
        ]
        return {"templates": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/scenarios/{scenario_id}/export-excel")
    def export_scenario_excel_for_task(task_id: str, scenario_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "scenarios.export_excel")
            art = conn.execute(
                """select * from artifact
                   where (artifact_id = %s or series_id = %s) and space_id = %s
                     and kind = 'scenario' and deleted_at is null and epoch >= %s and epoch <= %s
                   order by version desc limit 1""",
                (scenario_id, scenario_id, space["space_id"], min_ep, task["epoch"]),
            ).fetchone()
            if not art or not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(404, "no such calculator in this room")
            doc = json.loads(art["inline_content"])
            model = normalising.load(doc)
            plan = workbook.workbook(model)
            labels = sorted(set(art["label_ids"] or []))
            log_reads(
                conn,
                task,
                "scenarios",
                [
                    (
                        art["artifact_id"],
                        labels,
                        {"kind": "artifact", "title": art.get("title") or art["name"]},
                    )
                ],
            )
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/scenarios/{art['artifact_id']}/export-excel",
            payload={"viewer": task["requested_by"]},
        )
        if edge_res:
            return {**edge_res, "scenario_id": art["artifact_id"], "label_ids": labels}
        return {
            "scenario_id": art["artifact_id"],
            "title": art.get("title") or art["name"],
            "sheets": [s["name"] for s in plan.get("sheets", [])],
            "download_url": f"/api/scenarios/{art['artifact_id']}/export-excel",
            "link": f"/scenarios/{art['artifact_id']}",
            "label_ids": labels,
        }

    @router.post("/v1/tasks/{task_id}/calculators/save-personal", status_code=201)
    def save_personal_calculator_for_task(
        task_id: str, body: SavePersonalCalcIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "calculators.save_personal")
            who = check_person(conn, task, space, "calculators.save_personal")
            actor = who.principal_id
            carried_labels = set(_context_label_set(conn, task))
            if body.document is not None:
                raw_doc = text_cleaning.strip_room_provenance(body.document)
            elif body.scenario_id:
                art = conn.execute(
                    """select * from artifact
                       where (artifact_id = %s or series_id = %s) and space_id = %s
                         and kind = 'scenario' and deleted_at is null and epoch >= %s and epoch <= %s
                       order by version desc limit 1""",
                    (body.scenario_id, body.scenario_id, space["space_id"], min_ep, task["epoch"]),
                ).fetchone()
                if not art or not label_set_readable(art["label_ids"], permitted):
                    raise HTTPException(404, "source room calculator not found")
                carried_labels |= set(art["label_ids"] or [])
                raw_doc = text_cleaning.strip_room_provenance(json.loads(art["inline_content"]))
            else:
                raise HTTPException(422, "provide either scenario_id or document")
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            if body.description and body.description.strip():
                raw_doc["description"] = body.description.strip()
            try:
                doc, warnings = normalising.normalise(raw_doc, saved=body.document is None)
            except formats.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            model = normalising.load(doc)
            clean_title = text_cleaning.clean_single_line(doc["title"], 160)
            clean_desc = doc.get("description", "")
            clean_when = text_cleaning.clean_single_line(body.when_to_use, 400)
            clean_cat = text_cleaning.clean_single_line(body.category, 60) or "Custom"
            tags = text_cleaning.clean_tags(body.tags)
            texts = [*extract_text_values(doc), clean_title, clean_desc, clean_when, clean_cat, *tags]
            if hit := _scan_inline_dlp(conn, "\n".join(texts)):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            carried_labels |= set(classify_text_to_label_ids(conn, texts))
            sorted_labels = sorted(carried_labels)
            if sorted_labels and not label_set_readable(sorted_labels, viewer_permitted(conn, actor)):
                raise HTTPException(
                    403, "This content is restricted and cannot be saved to your personal library."
                )
            desired_slug = (body.slug or "").strip() or text_cleaning.slugify_title(clean_title)
            from session_svc.calculators import plain_words as words
            from session_svc.calculators.library.serializing.slugs import _unique_personal_slug

            slug = _unique_personal_slug(conn, actor, desired_slug)
            _raw, sha = text_cleaning.document_digest(doc)
            hl = words.headline(model)
            calc_id = new_id("clc")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """insert into calculator_def (
                     calc_id, slug, scope, owner_id, label_ids, title, description, when_to_use, category, tags,
                     agent_discoverable, status, active_version, is_builtin, created_by, updated_by
                   )
                   values (%s, %s, 'personal', %s, %s, %s, %s, %s, %s, %s, false, 'active', 1, false, %s, %s)""",
                (
                    calc_id,
                    slug,
                    actor,
                    sorted_labels,
                    clean_title,
                    clean_desc,
                    clean_when,
                    clean_cat,
                    tags,
                    actor,
                    actor,
                ),
            )
            conn.execute(
                """insert into calculator_def_version (
                     calc_version_id, calc_id, version, document, document_sha256, test_cases, headline, change_note, created_by
                   )
                   values (%s, %s, 1, %s::jsonb, %s, '[]'::jsonb, %s::jsonb, 'Saved by agent', %s)""",
                (new_id("clv"), calc_id, json.dumps(doc), sha, json.dumps(hl), actor),
            )
            return {
                "calc_id": calc_id,
                "slug": slug,
                "title": clean_title,
                "scope": "personal",
                "warnings": warnings,
                "link": f"/scenarios?calc={calc_id}",
            }
