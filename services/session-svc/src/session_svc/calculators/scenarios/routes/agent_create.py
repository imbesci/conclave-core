from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.calculators import plain_words as words
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.agent_sources import (
    _check_and_enrich_agent_sources,
    _require_active_task,
)
from session_svc.calculators.scenarios.schemas import AgentScenarioCreateIn
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.calculators.scenarios.stamps import _strip_client_stamps
from session_svc.calculators.scenarios.storage import (
    AgentsOrCoreCaller,
    _collect_strings,
    _insert_scenario_version,
    _scan_doc_dlp,
)
from session_svc.documents.artifacts.content_validation import _task_taint_labels
from session_svc.files.room_files import log_reads
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.epochs import epoch_info


def add_agent_create_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/scenarios", status_code=201)
    def agent_create_scenario(
        task_id: str, body: AgentScenarioCreateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.create`: validate, verify cited sources, evaluate base case, and store v1."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.create")
            template_ref: str | None = None
            extra_meta: dict[str, Any] | None = None
            lib_labels: set[int] = set()
            if body.from_slug or body.from_calc_id:
                from session_svc.calculators.library.task_library import visible_library_for_task

                visible = visible_library_for_task(
                    conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
                )
                match = None
                if body.from_calc_id:
                    match = next((c for c in visible if c["calc_id"] == body.from_calc_id), None)
                elif body.from_slug:
                    want = body.from_slug.strip().lower().lstrip("/")
                    match = next((c for c in visible if c["slug"] == want), None)
                if not match:
                    raise HTTPException(404, "discoverable library calculator not found in this space")
                raw_doc = deepcopy(
                    match["document"]
                    if isinstance(match["document"], dict)
                    else json.loads(match["document"])
                )
                template_ref = match["slug"]
                extra_meta = {
                    "library_calc_id": match["calc_id"],
                    "library_version": int(match["active_version"]),
                    "library_sha256": match["document_sha256"],
                }
                lib_labels = set(match.get("label_ids") or [])
                log_reads(
                    conn,
                    task,
                    "scenarios",
                    [
                        (
                            f"{match['calc_id']}@v{match['active_version']}",
                            sorted(lib_labels),
                            {
                                "kind": "library_instantiate",
                                "slug": match["slug"],
                                "scope": match["scope"],
                                "version": int(match["active_version"]),
                                "sha256": match["document_sha256"],
                                "title": match["title"],
                            },
                        )
                    ],
                )
                if body.title and body.title.strip():
                    raw_doc["title"] = body.title.strip()
                if body.description and body.description.strip():
                    raw_doc["description"] = body.description.strip()
                if body.defaults:
                    known_inputs = {
                        inp["name"]
                        for inp in raw_doc.get("inputs") or []
                        if isinstance(inp, dict) and inp.get("name")
                    }
                    unknown_keys = sorted(k for k in body.defaults if k not in known_inputs)
                    if unknown_keys:
                        raise HTTPException(
                            422,
                            {
                                "message": f"unknown input default(s): {', '.join(unknown_keys)}",
                                "problems": [
                                    f"defaults.{k}: unknown input for calculator '{match['slug']}'"
                                    for k in unknown_keys
                                ],
                            },
                        )
                    for inp in raw_doc.get("inputs") or []:
                        if inp["name"] in body.defaults:
                            inp["default"] = body.defaults[inp["name"]]
                if body.cases is not None:
                    raw_doc["cases"] = deepcopy(body.cases)
            elif body.document is not None:
                from session_svc.calculators.library.feature_checks import require_user_authoring_enabled

                require_user_authoring_enabled(conn, task["requested_by"], space_id=space["space_id"])
                raw_doc = deepcopy(body.document)
            else:
                raise HTTPException(400, "provide either document, from_slug, or from_calc_id")
            _strip_client_stamps(raw_doc, strip_sources=False)
            try:
                doc, warnings = normalising.normalise(raw_doc, saved=body.document is None)
            except formats.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            extra_labels, src_problems, src_warnings = _check_and_enrich_agent_sources(
                conn, task, space, permitted, doc
            )
            if src_problems:
                raise HTTPException(422, {"message": "; ".join(src_problems), "problems": src_problems})
            warnings = [*warnings, *src_warnings]
            _scan_doc_dlp(conn, doc, body.note)
            model = normalising.load(doc)
            base_lids = sorted(set(_task_taint_labels(conn, task, space)) | extra_labels | lib_labels)
            sc_texts: list[str] = [body.note] if body.note else []
            _collect_strings(doc, sc_texts)
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=sc_texts,
                existing_label_ids=base_lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "task labels exceed current room epoch")
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=lids, task=task
            )

            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=eff_epoch,
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=task["requested_by"],
                actor_name=f"Agent ({task['agent_role']})",
                task_id=task_id,
                author_role=task["agent_role"],
                save_note=body.note,
                template_id=template_ref,
                extra_meta=extra_meta,
                thread_root_id=root_id,
            )
            run = model.run()
            return {
                "scenario_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "title": doc["title"],
                "url": f"/scenarios/{art['artifact_id']}",
                "results": _serialize_results(model, run),
                "headline": words.headline(model),
                "warnings": warnings,
                "label_ids": lids,
            }
