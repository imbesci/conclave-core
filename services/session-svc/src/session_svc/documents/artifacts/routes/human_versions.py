from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.documents.artifacts.content_validation import _reject_nul
from session_svc.documents.artifacts.render_modes import (
    MAX_AGENT_COMMENTS,
    effective_render_mode,
    infer_mime_type,
)
from session_svc.documents.artifacts.schemas import ArtifactReviseCheckIn, HumanArtifactVersionIn
from session_svc.documents.artifacts.versions import newer_version, viewer_artifact
from session_svc.documents.comments_router import comment_labels, for_agent, load_comments, public
from session_svc.files.stored_files import StoredFile, clean_name, save_artifact
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.spaces.epochs import epoch_info


def add_human_versions_routes(router: APIRouter, db) -> None:
    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/revise-check")
    def revise_check(
        space_id: str, artifact_id: str, body: ArtifactReviseCheckIn, _=EdgeOrCoreCaller
    ) -> dict:
        """Preflight IFC/epoch check for 'Revise with agent' (C1 & C2):
        Refuses pre-join private-room artifacts, filters comments strictly to current-epoch permitted rows,
        and returns exact taint_label_ids so core stamps read_log atomically on task creation."""
        with db.tx() as conn:
            space, _mem, art, mine = viewer_artifact(conn, space_id, artifact_id, body.viewer)
            ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if not ep:
                raise HTTPException(409, "space epoch unavailable")
            permitted = set(ep["permitted_label_ids"])
            min_ep = _room_file_min_epoch(conn, space)
            if space["kind"] == "private" and art["epoch"] < min_ep:
                raise HTTPException(
                    403,
                    "cannot revise an artifact created before newer members joined this private room",
                )
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(
                    403, "artifact labels exceed what everyone in this room's current epoch may see"
                )

            open_comments: list[dict] = []
            taint_lids = set(art["label_ids"] or [])
            if body.include_open_comments:
                found = load_comments(
                    conn,
                    space_id,
                    [art["series_id"]],
                    min_epoch=min_ep,
                    readers=[mine, permitted],
                    open_only=True,
                )[:MAX_AGENT_COMMENTS]
                open_comments = [for_agent(c) for c in found]
                taint_lids |= comment_labels(found)
            rmode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
            diagram_scene: dict[str, Any] | None = None
            if rmode == "diagram" and art.get("inline_content"):
                try:
                    from session_svc.diagrams.model import describing

                    doc = json.loads(art["inline_content"])
                    has_live = False
                    lr = conn.execute(
                        """
                        select base_artifact_id, base_version, vis_epoch, vis_labels, elements, dirty
                        from diagram_live_state
                        where series_id = %s
                        """,
                        (art["series_id"],),
                    ).fetchone()
                    if (
                        lr
                        and bool(lr["dirty"])
                        and lr["base_artifact_id"] == art["artifact_id"]
                        and int(lr["base_version"]) == int(art["version"])
                        and label_set_readable(lr["vis_labels"], permitted)
                        and label_set_readable(lr["vis_labels"], mine)
                        and (
                            space["kind"] != "private"
                            or min_ep <= int(lr["vis_epoch"]) <= int(space["current_epoch"])
                        )
                        and isinstance(lr["elements"], list)
                    ):
                        doc = {**doc, "elements": lr["elements"]}
                        has_live = True
                        taint_lids |= set(lr["vis_labels"] or [])
                    sem = describing.summarize_semantic(doc)
                    candidate = {
                        "diagram_id": art["artifact_id"],
                        "version": int(art["version"]),
                        "has_unsaved_live_edits": has_live,
                        "nodes": sem.get("nodes") or [],
                        "edges": sem.get("edges") or [],
                        "frames": sem.get("frames") or [],
                    }
                    if len(json.dumps(candidate, ensure_ascii=False, separators=(",", ":"))) <= 12_000:
                        diagram_scene = candidate
                except Exception:
                    diagram_scene = None
            out_preflight: dict[str, Any] = {
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": art["version"],
                "name": art["name"],
                "title": art.get("title") or art["name"],
                "render_mode": rmode,
                "open_comments": open_comments,
                "taint_label_ids": sorted(taint_lids),
            }
            if diagram_scene is not None:
                out_preflight["diagram_scene"] = diagram_scene
            return out_preflight

    @router.get("/v1/spaces/{space_id}/artifacts/{artifact_id}/detail")
    def artifact_detail(
        space_id: str, artifact_id: str, viewer: str, page: int | None = None, _=EdgeOrCoreCaller
    ) -> dict:
        """Full artifact inspector payload: artifact metadata + inline content + version timeline + chunks + comments."""
        with db.tx() as conn:
            space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, viewer)
            min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
            v_rows = conn.execute(
                """
                select artifact_id, series_id, version, parent_artifact_id, title, name, kind, render_mode,
                       mime_type, size_bytes, content_sha256, epoch, task_id, uploaded_by, page_count,
                       meta, label_ids, created_at
                from artifact
                where space_id = %s and series_id = %s and epoch >= %s and deleted_at is null
                  and (classification_state = 'ready' or uploaded_by = %s)
                order by version desc, created_at desc
                """,
                (space_id, art["series_id"], min_ep, viewer),
            ).fetchall()
            visible_v_rows = [r for r in v_rows if label_set_readable(r["label_ids"], mine)]
            visible_ids = {r["artifact_id"] for r in visible_v_rows}
            versions: list[dict] = []
            for r in visible_v_rows:
                item = {k: v for k, v in dict(r).items() if k != "label_ids"}
                item["render_mode"] = effective_render_mode(
                    item.get("render_mode"), item["kind"], item["name"]
                )
                item["mime_type"] = item.get("mime_type") or infer_mime_type(
                    item["render_mode"], item["name"]
                )
                item["title"] = item.get("title") or item["name"]
                if item.get("parent_artifact_id") not in visible_ids:
                    item["parent_artifact_id"] = None
                versions.append(item)

            if page is not None and page >= 1:
                chunks = conn.execute(
                    """
                    select chunk_id, page, ord, heading, text
                    from space_file_chunk
                    where artifact_id = %s and page = %s
                    order by ord
                    """,
                    (artifact_id, page),
                ).fetchall()
            else:
                chunks = conn.execute(
                    """
                    select chunk_id, page, ord, heading, text
                    from space_file_chunk
                    where artifact_id = %s
                    order by ord
                    limit 250
                    """,
                    (artifact_id,),
                ).fetchall()

            comments = [
                public(c)
                for c in load_comments(conn, space_id, [art["series_id"]], min_epoch=min_ep, readers=[mine])
                if c["artifact_id"] in visible_ids
            ]
            art_dict = dict(art)
            rmode = effective_render_mode(art_dict.get("render_mode"), art_dict["kind"], art_dict["name"])
            art_dict["render_mode"] = rmode
            art_dict["mime_type"] = art_dict.get("mime_type") or infer_mime_type(rmode, art_dict["name"])
            art_dict["title"] = art_dict.get("title") or art_dict["name"]
            if art_dict.get("parent_artifact_id") not in visible_ids:
                art_dict["parent_artifact_id"] = None
            return {
                "artifact": art_dict,
                "versions": versions,
                "chunks": chunks,
                "comments": comments,
            }

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/versions", status_code=201)
    def create_human_artifact_version(
        space_id: str, artifact_id: str, body: HumanArtifactVersionIn, _=EdgeOrCoreCaller
    ) -> dict:
        """Save an edited Office/binary file from the browser viewer as v(N+1) in the same artifact series."""
        _reject_nul(body.uploaded_by, body.uri, body.name, body.kind, body.note, body.meta, body.chunks)
        with db.tx() as conn:
            space, mem, parent, mine = viewer_artifact(conn, space_id, artifact_id, body.uploaded_by)
            from session_svc.features.evaluation import is_feature_enabled

            req_flag = "document_review" if body.source == "tracked_changes" else "in_browser_editing"
            if not is_feature_enabled(conn, req_flag, body.uploaded_by, space_id=space_id):
                raise HTTPException(
                    403,
                    "Document co-review is disabled by feature flag policy."
                    if req_flag == "document_review"
                    else "In-browser document editing is disabled by feature flag policy.",
                )
            if parent["kind"] in ("diagram", "scenario"):
                raise HTTPException(
                    400,
                    f"cannot upload a file version onto a {parent['kind']} series; use the {parent['kind']} editor",
                )
            if body.only_if_latest and (newer := newer_version(conn, space, mem, parent, mine)):
                raise newer
            name = clean_name(body.name or parent["name"], parent["name"])
            said = f"Saved v{{version}} of {name}" + (f": {body.note.strip()}" if body.note.strip() else "")
            return save_artifact(
                conn,
                StoredFile(
                    uri=body.uri,
                    name=name,
                    kind=body.kind or parent["kind"],
                    size_bytes=body.size_bytes,
                    page_count=body.page_count,
                    meta=body.meta,
                    chunks=body.chunks,
                    text_pending=body.text_pending,
                    notice=body.notice,
                ),
                space=space,
                saved_by=body.uploaded_by,
                revises=parent,
                note=body.note,
                message=said if body.post_message else None,
            )
