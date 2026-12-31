from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.diagrams.access import (
    MAX_DIAGRAM_BYTES,
    _can_viewer_read_row,
    _require_viewer_diagram_meta,
    _scan_diagram_dlp,
    _true_latest_meta,
)
from session_svc.diagrams.live_editing.hub import diagram_hub
from session_svc.diagrams.live_state import _lock_or_init_live_state
from session_svc.diagrams.model import describing, limits, merging, sanitizing, validation
from session_svc.diagrams.schemas import LiveDiagramOpIn
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.membership.lookups import _principal


def add_live_ops_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/diagrams/{diagram_id}/live-op")
    def diagram_live_op(diagram_id: str, body: LiveDiagramOpIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Apply a live multiplayer cursor/presence/element delta with full membership, epoch, and DLP checks."""
        validation.validate_diagram_payload(
            diagram_id,
            body.principal_id,
            body.client_id,
            body.elements,
            body.selectedElementIds,
        )
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_diagram_meta(conn, diagram_id, body.principal_id)
            min_ep = int(mem["joined_epoch"])
            series_id = str(art["series_id"])

            if not diagram_hub.owns_or_unclaimed(series_id, body.client_id, body.principal_id):
                raise HTTPException(403, "client_id belongs to another collaborator")

            if body.op == "leave":
                diagram_hub.publish_op(
                    space_id=space["space_id"],
                    series_id=series_id,
                    op="leave",
                    payload={"client_id": body.client_id, "principal_id": body.principal_id},
                    vis_epoch=int(art["epoch"]),
                    vis_labels=list(art["label_ids"] or []),
                    conn=conn,
                )
                return {"ok": True, "series_id": series_id}

            true_latest = _true_latest_meta(conn, space["space_id"], series_id) or art
            can_access_live = art["artifact_id"] == true_latest["artifact_id"] and _can_viewer_read_row(
                space, min_ep, mine, true_latest
            )

            actor = _principal(conn, body.principal_id)
            dname = actor.get("display_name") or body.principal_id

            if body.op in ("join", "cursor"):
                if not can_access_live:
                    return {"ok": True, "series_id": series_id, "live": False}
                payload: dict[str, Any] = {
                    "client_id": body.client_id,
                    "principal_id": body.principal_id,
                    "display_name": dname,
                }
                if body.op == "cursor":
                    if body.pointer is not None:
                        payload["pointer"] = body.pointer.model_dump()
                    if body.button is not None:
                        payload["button"] = body.button
                    if body.selectedElementIds is not None:
                        payload["selectedElementIds"] = body.selectedElementIds
                diagram_hub.publish_op(
                    space_id=space["space_id"],
                    series_id=series_id,
                    op=body.op,
                    payload=payload,
                    vis_epoch=int(true_latest["epoch"]),
                    vis_labels=list(true_latest["label_ids"] or []),
                    conn=conn,
                )
                return {"ok": True, "series_id": series_id}

            if space.get("archived_at") is not None:
                raise HTTPException(409, "This session is archived.")
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            true_latest = _true_latest_meta(conn, space["space_id"], series_id) or art
            if art["artifact_id"] != true_latest["artifact_id"] or not _can_viewer_read_row(
                space, min_ep, mine, true_latest
            ):
                raise HTTPException(409, "live editing is only available on the latest diagram version")

            live_state = _lock_or_init_live_state(conn, true_latest)
            if not label_set_readable(live_state["vis_labels"], mine) or (
                space["kind"] == "private" and int(live_state["vis_epoch"]) < min_ep
            ):
                raise HTTPException(403, "your current access does not permit live editing this diagram")

            raw_els = body.elements or []
            if len(raw_els) > limits.MAX_ELEMENTS:
                raise HTTPException(400, f"too many elements in live update (max {limits.MAX_ELEMENTS})")

            _scan_diagram_dlp(conn, raw_input=raw_els, context="diagram edit")
            san = [
                s
                for idx, e in enumerate(raw_els)
                if (s := sanitizing.sanitize_raw_element(e, idx=idx)) is not None
            ]
            merged, changed, sync_back = merging.reconcile_elements_with_sync(
                live_state["elements"],
                san,
                clamp_version_jumps=True,
                in_place=True,
            )
            if not changed:
                return {
                    "ok": True,
                    "series_id": series_id,
                    "seq": int(live_state["seq"]),
                    "accepted": 0,
                    **({"sync_elements": sync_back} if sync_back else {}),
                }

            _scan_diagram_dlp(conn, elements=merged, context="diagram edit")

            live_corpus = describing.dlp_scan_corpus(raw_input=raw_els, elements=merged)
            next_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.principal_id,
                texts=live_corpus,
                existing_label_ids=(
                    set(live_state["vis_labels"] or [])
                    | set(true_latest["label_ids"] or [])
                    | set(_division_upload_labels(conn, space))
                ),
                epoch=int(live_state["vis_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )

            merged_json = json.dumps(merged, ensure_ascii=False, separators=(",", ":"))
            if len(merged_json.encode("utf-8")) > MAX_DIAGRAM_BYTES:
                raise HTTPException(400, f"diagram exceeds {MAX_DIAGRAM_BYTES // 1000} KB size limit")

            upd = conn.execute(
                """
                update diagram_live_state
                set elements = %s::jsonb,
                    dirty = true,
                    dirty_by = %s,
                    vis_labels = %s,
                    seq = seq + 1,
                    updated_at = now()
                where series_id = %s
                returning seq
                """,
                (merged_json, dname[:120], next_labels, series_id),
            ).fetchone()
            new_seq = int(upd["seq"]) if upd else int(live_state["seq"]) + 1

            diagram_hub.publish_op(
                space_id=space["space_id"],
                series_id=series_id,
                op="elements",
                payload={
                    "seq": new_seq,
                    "client_id": body.client_id,
                    "principal_id": body.principal_id,
                    "display_name": dname,
                    "elements": changed,
                    "dirty": True,
                },
                vis_epoch=int(live_state["vis_epoch"]),
                vis_labels=next_labels,
                conn=conn,
            )
            return {
                "ok": True,
                "series_id": series_id,
                "seq": new_seq,
                "accepted": len(changed),
                **({"sync_elements": sync_back} if sync_back else {}),
            }
