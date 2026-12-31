from __future__ import annotations

import json

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_service import new_id
from fastapi import APIRouter, HTTPException

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.documents.artifacts.content_validation import (
    _has_visible_text,
    _reject_nul,
    _sanitize_content,
    _task_taint_labels,
)
from session_svc.documents.artifacts.render_modes import (
    VALID_INTERACTIVE_MODES,
    AgentsOrCoreCaller,
    effective_render_mode,
    infer_mime_type,
)
from session_svc.documents.artifacts.schemas import TaskArtifactReviseIn
from session_svc.documents.artifacts.versions import refuse_if_newer
from session_svc.files.room_files import active_task
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import epoch_info


def add_agent_revisions_routes(router: APIRouter, db) -> None:
    @router.post("/v1/tasks/{task_id}/artifacts/{artifact_id}/revise", status_code=201)
    def revise_task_artifact(
        task_id: str, artifact_id: str, body: TaskArtifactReviseIn, _=AgentsOrCoreCaller
    ) -> dict:
        """Create v(N+1) of an existing interactive artifact via surgical find/replace edits or full replacement."""
        if body.content is None and not body.edits:
            raise HTTPException(400, "provide either 'edits' patches or replacement 'content'")
        _reject_nul(artifact_id, body.title, body.content, body.summary, [e.model_dump() for e in body.edits])
        if body.title is not None and not body.title.strip():
            raise HTTPException(400, "artifact title cannot be empty")

        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            blocked_pol = check_tool_policy_allowed(conn, task, space, "artifacts.revise")
            if blocked_pol:
                raise HTTPException(403, blocked_pol)

            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                (artifact_id, space["space_id"]),
            ).fetchone()
            if not parent or parent.get("classification_state", "ready") != "ready":
                raise HTTPException(404, "unknown artifact")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "unknown artifact")
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "unknown artifact")
            render_mode = effective_render_mode(parent.get("render_mode"), parent["kind"], parent["name"])
            if render_mode not in VALID_INTERACTIVE_MODES or parent.get("inline_content") is None:
                raise HTTPException(
                    400,
                    f"artifact {artifact_id} is binary ({render_mode}); use sandbox.office_mutate for Office files",
                )
            parent_lids = list(parent["label_ids"] or [])
            if not parent_lids:
                parent_lids = [int(intern_label(conn, Label.of([], [])))]
            for idx, lid in enumerate(parent_lids):
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'artifacts', %s, %s)
                    """,
                    (
                        task_id,
                        task["root_task_id"],
                        int(lid),
                        artifact_id,
                        json.dumps({"kind": "artifact", "title": parent["title"] or parent["name"]})
                        if idx == 0
                        else "{}",
                    ),
                )

        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                (artifact_id, space["space_id"]),
            ).fetchone()
            if not parent or parent.get("inline_content") is None:
                raise HTTPException(404, "unknown artifact")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "unknown artifact")
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "unknown artifact")
            render_mode = effective_render_mode(parent.get("render_mode"), parent["kind"], parent["name"])
            refuse_if_newer(conn, task, space, parent, min_ep, permitted)

            updated = parent["inline_content"]
            if body.content is not None:
                updated = body.content
            else:
                for idx, ed in enumerate(body.edits):
                    if ed.find not in updated:
                        raise HTTPException(
                            400, f"edit #{idx + 1} could not locate target text in artifact {artifact_id}"
                        )
                    updated = updated.replace(ed.find, ed.replace, 1)

            if body.title is not None and not _has_visible_text(body.title):
                raise HTTPException(400, "artifact title cannot be empty")
            new_title = (body.title or parent["title"] or parent["name"]).strip()[:160]
            content, sha = _sanitize_content(conn, render_mode, updated, new_title, body.summary)
            from session_svc.access.viewer_access.threads import effective_thread_visibility
            from session_svc.governance.content_guard.checking import classify_and_check_room_content

            lids = sorted(set(_task_taint_labels(conn, task, space)) | set(parent["label_ids"] or []))
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=[new_title, body.summary, content],
                existing_label_ids=lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "revised artifact taint labels exceed current room epoch")
            rev_epoch = (
                min(int(task["epoch"]), int(parent["epoch"]))
                if space["kind"] == "private"
                else int(task["epoch"])
            )
            rev_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=rev_epoch, label_ids=lids, task=task
            )

            series_id = parent["series_id"]
            max_row = conn.execute(
                "select max(version) as mv from artifact where series_id = %s", (series_id,)
            ).fetchone()
            next_version = int(max_row["mv"] or 1) + 1
            new_art_id = new_id("art")
            uri = f"inline://{space['space_id']}/e{rev_epoch}/{new_art_id}"
            size_bytes = len(content.encode("utf-8"))
            meta = {
                **(parent.get("meta") if isinstance(parent.get("meta"), dict) else {}),
                "raw_sha256": sha,
                "revision_summary": body.summary.strip(),
                "interactive": True,
                "author_role": task["agent_role"],
            }
            conn.execute("select set_config('conclave.actor', %s, true)", (task["requested_by"],))
            conn.execute(
                """
                insert into artifact (
                    artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                    series_id, version, parent_artifact_id, title, mime_type, content_sha256,
                    render_mode, inline_content, meta
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    new_art_id,
                    space["space_id"],
                    rev_epoch,
                    task_id,
                    lids,
                    uri,
                    render_mode,
                    parent["name"],
                    size_bytes,
                    series_id,
                    next_version,
                    artifact_id,
                    new_title,
                    parent["mime_type"] or infer_mime_type(render_mode, parent["name"]),
                    sha,
                    render_mode,
                    content,
                    json.dumps(meta),
                ),
            )
            hub.publish_space_event(
                space["space_id"],
                "artifact",
                epoch=rev_epoch,
                thread_root_id=root_id,
                vis_epoch=rev_epoch,
                vis_labels=lids,
                conn=conn,
            )
            return {
                "artifact_id": new_art_id,
                "series_id": series_id,
                "version": next_version,
                "parent_artifact_id": artifact_id,
                "title": new_title,
                "name": parent["name"],
                "render_mode": render_mode,
                "mime_type": parent["mime_type"] or infer_mime_type(render_mode, parent["name"]),
                "size_bytes": size_bytes,
                "content_sha256": sha,
                "label_ids": lids,
            }
