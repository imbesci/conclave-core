from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.diagrams.access import (
    _can_viewer_read_row,
    _require_viewer_diagram,
    _scan_diagram_dlp,
    _true_latest_meta,
)
from session_svc.diagrams.model import describing, limits, merging, validation
from session_svc.diagrams.schemas import HumanDiagramVersionIn
from session_svc.diagrams.versions import (
    _conflict_409_for_visible,
    _conflict_409_opaque,
    _insert_diagram_version,
    _serialize_diagram,
    _visible_versions,
)
from session_svc.files.stored_files import version_epoch
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.membership.lookups import _principal


def add_versions_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/diagrams/{diagram_id}/versions", status_code=201)
    def save_human_diagram_version(
        diagram_id: str, body: HumanDiagramVersionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        validation.validate_diagram_payload(
            diagram_id,
            body.saved_by,
            body.document,
            body.elements,
            body.app_state,
            body.title,
            body.description,
            body.note,
            body.sender_client_id,
        )
        with db.tx() as conn:
            space, mem, parent, mine = _require_viewer_diagram(conn, diagram_id, body.saved_by)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "This session is archived.")
            min_ep = int(mem["joined_epoch"])
            series_id = str(parent["series_id"])

            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            true_latest = _true_latest_meta(conn, space["space_id"], series_id) or parent
            can_see_true_latest = _can_viewer_read_row(space, min_ep, mine, true_latest)
            if not can_see_true_latest:
                raise _conflict_409_opaque()

            live_row = conn.execute(
                "select vis_epoch, vis_labels, dirty, base_version, elements from diagram_live_state where series_id = %s for update",
                (series_id,),
            ).fetchone()

            is_behind = parent["artifact_id"] != true_latest["artifact_id"] or (
                body.base_version is not None and int(true_latest["version"]) > body.base_version
            )
            if is_behind and not body.overwrite_newer and not body.restore_version:
                raise _conflict_409_for_visible(true_latest)
            if (
                body.restore_version
                and body.base_version is not None
                and not body.overwrite_newer
                and int(true_latest["version"]) > body.base_version
            ):
                raise _conflict_409_for_visible(true_latest)

            actor = _principal(conn, body.saved_by)
            parent_doc = json.loads(parent["inline_content"])
            div_lids = _division_upload_labels(conn, space)

            if body.restore_version:
                candidate = deepcopy(parent_doc)
                doc, warnings = merging.normalize_document(
                    candidate, fallback_title=parent["title"] or "Untitled diagram", strip_deleted=True
                )
                save_note = body.note.strip() or f"Restored from v{parent['version']}"
                _scan_diagram_dlp(conn, doc=doc, extra=(save_note,))
                lid_set: set[int] = (
                    set(parent["label_ids"] or []) | set(true_latest["label_ids"] or []) | set(div_lids)
                )
                target_epoch = version_epoch(space, int(parent["epoch"]))
                if space["kind"] == "private":
                    target_epoch = min(target_epoch, int(true_latest["epoch"]))
                if live_row is not None:
                    lid_set.update(live_row["vis_labels"] or [])
                    if space["kind"] == "private":
                        target_epoch = min(target_epoch, int(live_row["vis_epoch"]))
                lids = sorted(lid_set)
            else:
                candidate = deepcopy(body.document) if body.document is not None else deepcopy(parent_doc)
                if body.elements is not None:
                    candidate["elements"] = deepcopy(body.elements)
                if body.app_state is not None:
                    candidate["appState"] = deepcopy(body.app_state)
                if body.title is not None and body.title.strip():
                    candidate["title"] = body.title.strip()
                if body.description is not None:
                    candidate["description"] = body.description.strip()
                if (
                    parent["artifact_id"] == true_latest["artifact_id"]
                    and live_row is not None
                    and bool(live_row["dirty"])
                    and int(live_row["base_version"]) == int(parent["version"])
                    and isinstance(live_row["elements"], list)
                    and isinstance(candidate.get("elements"), list)
                ):
                    merged_for_save, _ = merging.reconcile_elements(
                        live_row["elements"],
                        candidate["elements"],
                        clamp_version_jumps=False,
                    )
                    candidate["elements"] = merged_for_save
                try:
                    doc, warnings = merging.normalize_document(
                        candidate, fallback_title=parent["title"] or "Untitled diagram", strip_deleted=True
                    )
                except limits.DiagramProblems as exc:
                    raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
                save_note = body.note.strip()
                raw_client = {
                    k: v
                    for k, v in (
                        ("document", body.document),
                        ("elements", body.elements),
                        ("title", body.title),
                        ("description", body.description),
                    )
                    if v is not None
                }
                _scan_diagram_dlp(conn, raw_input=raw_client, doc=doc, extra=(save_note,))

                lid_set: set[int] = set(parent["label_ids"] or []) | set(div_lids)
                target_epoch = version_epoch(space, int(parent["epoch"]))
                if parent["artifact_id"] != true_latest["artifact_id"]:
                    lid_set.update(true_latest["label_ids"] or [])
                    if space["kind"] == "private":
                        target_epoch = min(target_epoch, int(true_latest["epoch"]))
                if live_row is not None and (
                    bool(live_row["dirty"]) or parent["artifact_id"] != true_latest["artifact_id"]
                ):
                    lid_set.update(live_row["vis_labels"] or [])
                    if space["kind"] == "private":
                        target_epoch = min(target_epoch, int(live_row["vis_epoch"]))
                save_corpus = describing.dlp_scan_corpus(
                    raw_input=raw_client, canonical_doc=doc, extra=(save_note,)
                )
                lids = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=body.saved_by,
                    texts=save_corpus,
                    existing_label_ids=lid_set,
                    epoch=target_epoch,
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )

            if not label_set_readable(lids, mine) or (space["kind"] == "private" and target_epoch < min_ep):
                raise HTTPException(403, "you can't save a diagram built from sources you can't read")

            parent_meta = parent["meta"] if isinstance(parent["meta"], dict) else {}
            art = _insert_diagram_version(
                conn,
                space=space,
                epoch=target_epoch,
                doc=doc,
                label_ids=lids,
                actor_id=body.saved_by,
                actor_name=actor.get("display_name") or body.saved_by,
                uploaded_by=body.saved_by,
                parent=parent,
                save_note=save_note,
                template_id=parent_meta.get("template_id"),
                post_message=body.post_message,
                sender_client_id=body.sender_client_id,
                replace_scene=body.restore_version,
                series_locked=True,
            )
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return _serialize_diagram(space, art, versions, warnings=warnings)
