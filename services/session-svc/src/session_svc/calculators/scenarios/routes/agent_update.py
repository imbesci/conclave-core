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
from session_svc.calculators.scenarios.schemas import AgentScenarioUpdateIn
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.calculators.scenarios.stamps import (
    _reconcile_agent_update_stamps_and_sources,
    _strip_client_stamps,
)
from session_svc.calculators.scenarios.storage import (
    SCENARIO_KIND,
    AgentsOrCoreCaller,
    _collect_strings,
    _insert_scenario_version,
    _scan_doc_dlp,
)
from session_svc.documents.artifacts.content_validation import _task_taint_labels
from session_svc.files.room_files import log_reads
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.epochs import epoch_info


def add_agent_update_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/scenarios/{scenario_id}")
    def agent_read_scenario(task_id: str, scenario_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Agent tool `scenarios.read`: read a visible calculator in the task's room and record taint."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.read")
            art = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                (scenario_id, space["space_id"], SCENARIO_KIND),
            ).fetchone()
            if not art:
                art = conn.execute(
                    """
                    select * from artifact
                    where series_id = %s and space_id = %s and kind = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (scenario_id, space["space_id"], SCENARIO_KIND),
                ).fetchone()
            if not art:
                raise HTTPException(404, "calculator not found")
            if space["kind"] == "private" and (art["epoch"] < min_ep or art["epoch"] > task["epoch"]):
                raise HTTPException(404, "calculator not found")
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(404, "calculator not found")

            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        art["artifact_id"],
                        list(art["label_ids"] or []),
                        {"kind": "scenario", "artifact_id": art["artifact_id"], "title": art["title"]},
                    )
                ],
            )

            doc = json.loads(art["inline_content"])
            model = normalising.load(doc)
            run = model.run()
            return {
                "scenario_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "title": doc["title"],
                "url": f"/scenarios/{art['artifact_id']}",
                "document": doc,
                "results": _serialize_results(model, run),
                "label_ids": list(art["label_ids"] or []),
            }

    @router.post("/v1/tasks/{task_id}/scenarios/{scenario_id}/update", status_code=201)
    def agent_update_scenario(
        task_id: str, scenario_id: str, body: AgentScenarioUpdateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.update`: save a new version of an existing calculator, inheriting parent labels."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.update")
            if body.document is not None or any(
                getattr(body, f) is not None
                for f in ("periods", "inputs", "tables", "formulas", "outputs", "sensitivity", "charts")
            ):
                from session_svc.calculators.library.feature_checks import require_user_authoring_enabled

                require_user_authoring_enabled(conn, task["requested_by"], space_id=space["space_id"])
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                (scenario_id, space["space_id"], SCENARIO_KIND),
            ).fetchone()
            if not parent:
                parent = conn.execute(
                    """
                    select * from artifact
                    where series_id = %s and space_id = %s and kind = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (scenario_id, space["space_id"], SCENARIO_KIND),
                ).fetchone()
            if not parent:
                raise HTTPException(404, "calculator not found")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "calculator not found")
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "calculator not found")

            parent_art_id = parent["artifact_id"]
            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        parent_art_id,
                        list(parent["label_ids"] or []),
                        {"kind": "scenario", "artifact_id": parent_art_id, "title": parent["title"]},
                    )
                ],
            )

        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.update")
            if body.document is not None or any(
                getattr(body, f) is not None
                for f in ("periods", "inputs", "tables", "formulas", "outputs", "sensitivity", "charts")
            ):
                from session_svc.calculators.library.feature_checks import require_user_authoring_enabled

                require_user_authoring_enabled(conn, task["requested_by"], space_id=space["space_id"])
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                (parent_art_id, space["space_id"], SCENARIO_KIND),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "calculator not found")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "calculator not found")
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "calculator not found")

            parent_doc = json.loads(parent["inline_content"])
            if body.document is not None:
                candidate = deepcopy(body.document)
            else:
                candidate = deepcopy(parent_doc)
                for field_name in (
                    "title",
                    "description",
                    "periods",
                    "inputs",
                    "tables",
                    "formulas",
                    "outputs",
                    "sensitivity",
                    "charts",
                    "cases",
                ):
                    val = getattr(body, field_name)
                    if val is not None:
                        candidate[field_name] = deepcopy(val)
                if body.add_cases:
                    existing = list(candidate.get("cases") or [])
                    by_name = {
                        c["name"].casefold(): idx
                        for idx, c in enumerate(existing)
                        if isinstance(c, dict) and c.get("name")
                    }
                    for c in body.add_cases:
                        if (
                            isinstance(c, dict)
                            and isinstance(c.get("name"), str)
                            and c["name"].casefold() in by_name
                        ):
                            existing[by_name[c["name"].casefold()]] = deepcopy(c)
                        else:
                            existing.append(deepcopy(c))
                    candidate["cases"] = existing

            _strip_client_stamps(candidate, strip_sources=False)
            try:
                doc, warnings = normalising.normalise(candidate)
            except formats.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

            doc_to_check = _reconcile_agent_update_stamps_and_sources(doc, parent_doc)
            extra_labels, src_problems, src_warnings = _check_and_enrich_agent_sources(
                conn, task, space, permitted, doc_to_check
            )
            if src_problems:
                raise HTTPException(422, {"message": "; ".join(src_problems), "problems": src_problems})

            warnings = [*warnings, *src_warnings]
            _scan_doc_dlp(conn, doc, body.note)
            model = normalising.load(doc)
            base_lids = sorted(
                set(_task_taint_labels(conn, task, space)) | set(parent["label_ids"] or []) | extra_labels
            )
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
            upd_epoch = (
                min(int(task["epoch"]), int(parent["epoch"]))
                if space["kind"] == "private"
                else int(task["epoch"])
            )
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=upd_epoch, label_ids=lids, task=task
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
                parent=parent,
                save_note=body.note,
                thread_root_id=root_id,
            )
            run = model.run()
            return {
                "scenario_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "parent_scenario_id": parent["artifact_id"],
                "title": doc["title"],
                "url": f"/scenarios/{art['artifact_id']}",
                "results": _serialize_results(model, run),
                "headline": words.headline(model),
                "warnings": warnings,
                "label_ids": lids,
            }
