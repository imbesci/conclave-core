from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.calculators import can_remove_room_calculator
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.access import _require_viewer_scenario
from session_svc.calculators.scenarios.schemas import HumanScenarioVersionIn
from session_svc.calculators.scenarios.serializing import _serialize_scenario, _visible_versions
from session_svc.calculators.scenarios.stamps import (
    _prepare_human_candidate,
    _reconcile_human_stamps_and_sources,
)
from session_svc.calculators.scenarios.storage import (
    SCENARIO_KIND,
    _collect_strings,
    _insert_scenario_version,
    _scan_doc_dlp,
)
from session_svc.files.stored_files import version_epoch
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.lookups import _principal


def add_versions_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/scenarios/{scenario_id}")
    def get_scenario(scenario_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_scenario(conn, scenario_id, viewer)
            from session_svc.calculators.library.feature_checks import require_calculators_enabled

            require_calculators_enabled(conn, viewer, space_id=space["space_id"])
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return _serialize_scenario(conn, space, art, versions, viewer=viewer)

    @router.delete("/v1/scenarios/{scenario_id}")
    def remove_scenario(scenario_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Soft-remove a room calculator series from its room so neither people nor agents can see or run it."""
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_scenario(conn, scenario_id, actor)
            from session_svc.calculators.library.feature_checks import require_calculators_enabled

            require_calculators_enabled(conn, actor, space_id=space["space_id"])
            if space.get("archived_at") is not None:
                raise HTTPException(409, "This session is archived.")
            series_id = art["series_id"]
            conn.execute("select 1 from space where space_id = %s for key share", (space["space_id"],))
            conn.execute(
                "select pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"scenario_series:{series_id}",)
            )
            conn.execute(
                "select artifact_id from artifact where series_id = %s order by artifact_id for update",
                (series_id,),
            )
            min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
            all_rows = conn.execute(
                """
                select artifact_id, series_id, version, epoch, uploaded_by, meta, label_ids, deleted_at
                from artifact
                where space_id = %s and series_id = %s and kind = %s
                order by version asc, created_at asc
                """,
                (space["space_id"], series_id, SCENARIO_KIND),
            ).fetchall()
            active_rows = [r for r in all_rows if r["deleted_at"] is None]
            visible = [
                r for r in active_rows if r["epoch"] >= min_ep and label_set_readable(r["label_ids"], mine)
            ]
            if not visible:
                raise HTTPException(404, "calculator not found")
            first_meta = all_rows[0]["meta"] if isinstance(all_rows[0].get("meta"), dict) else {}
            origin_creator = (all_rows[0].get("uploaded_by") or None) or first_meta.get("saved_by")
            if not can_remove_room_calculator(conn, space, origin_creator, actor):
                if space["kind"] == "division":
                    raise HTTPException(
                        403, "Only the creator or a division administrator can remove this calculator."
                    )
                if space["kind"] == "private":
                    raise HTTPException(403, "Only the creator or room owner can remove this calculator.")
                raise HTTPException(403, "You cannot remove this calculator.")

            active_ids = [r["artifact_id"] for r in active_rows]
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """
                update artifact
                set deleted_at = now(), deleted_by = %s
                where artifact_id = any(%s)
                """,
                (actor, active_ids),
            )
            buckets: dict[tuple[int, tuple[int, ...]], None] = {}
            for r in active_rows:
                buckets[(int(r["epoch"]), tuple(sorted(r["label_ids"] or [])))] = None
            for vis_epoch, vis_labels in buckets:
                hub.publish_space_event(
                    space["space_id"],
                    "artifact",
                    epoch=vis_epoch,
                    vis_epoch=vis_epoch,
                    vis_labels=list(vis_labels),
                    conn=conn,
                )
            return {
                "removed": True,
                "scenario_id": art["artifact_id"],
                "series_id": series_id,
                "versions_removed": len(visible),
            }

    @router.post("/v1/scenarios/{scenario_id}/versions", status_code=201)
    def save_human_scenario_version(
        scenario_id: str, body: HumanScenarioVersionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Save a person's edited assumptions or named cases as a new version, recording who saved it."""
        with db.tx() as conn:
            space, mem, parent, mine = _require_viewer_scenario(conn, scenario_id, body.saved_by)
            from session_svc.calculators.library.feature_checks import (
                require_calculators_enabled,
                require_user_authoring_enabled,
            )

            require_calculators_enabled(conn, body.saved_by, space_id=space["space_id"])
            if space.get("archived_at") is not None:
                raise HTTPException(409, "This session is archived.")
            if body.document is not None:
                require_user_authoring_enabled(conn, body.saved_by, space_id=space["space_id"])
            actor = _principal(conn, body.saved_by)
            parent_doc = json.loads(parent["inline_content"])
            candidate = _prepare_human_candidate(parent_doc, body)
            try:
                doc, warnings = normalising.normalise(candidate, saved=body.document is None)
            except formats.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            _reconcile_human_stamps_and_sources(doc, parent_doc, actor)
            model = normalising.load(doc)
            _scan_doc_dlp(conn, doc, body.note)

            texts: list[str] = [body.note] if body.note else []
            _collect_strings(doc, texts)
            target_epoch = version_epoch(space, int(parent["epoch"]))
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.saved_by,
                texts=texts,
                existing_label_ids=set(parent["label_ids"] or []) | set(_division_upload_labels(conn, space)),
                epoch=target_epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )

            parent_meta = parent["meta"] if isinstance(parent["meta"], dict) else {}
            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=target_epoch,
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=body.saved_by,
                actor_name=actor.get("display_name") or body.saved_by,
                uploaded_by=body.saved_by,
                parent=parent,
                save_note=body.note,
                template_id=parent_meta.get("template_id"),
                post_message=body.post_message,
                base_version=body.base_version,
                overwrite_newer=body.overwrite_newer,
                viewer_min_epoch=mem["joined_epoch"],
                viewer_labels=mine,
            )
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return {
                **_serialize_scenario(conn, space, art, versions, viewer=body.saved_by),
                "warnings": warnings,
            }
