from __future__ import annotations

import json
from typing import NamedTuple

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
    MAX_AGENT_COMMENTS,
    AgentsOrCoreCaller,
    effective_render_mode,
    infer_mime_type,
)
from session_svc.documents.artifacts.schemas import TaskArtifactCreateIn
from session_svc.documents.artifacts.versions import _default_filename, refuse_if_newer
from session_svc.documents.comments_router import comment_labels, for_agent, load_comments
from session_svc.files.room_files import active_task
from session_svc.files.stored_files import clean_name
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import epoch_info


class _NewVersion(NamedTuple):
    content: str
    sha: str
    label_ids: list[int]
    series_id: str | None
    version: int
    parent_id: str | None
    epoch: int


def _store_task_artifact(
    task_id: str, body: TaskArtifactCreateIn, conn, task, space, new: _NewVersion
) -> dict:
    from session_svc.access.viewer_access.threads import effective_thread_visibility

    content, sha, lids, series_id, version, parent_id, art_epoch = new
    art_epoch, lids, root_id = effective_thread_visibility(
        conn, space, epoch=art_epoch, label_ids=lids, task=task
    )

    artifact_id = new_id("art")
    if not series_id:
        series_id = artifact_id
    default_name = _default_filename(body.title, body.render_mode)
    filename = clean_name(body.name, default_name) if body.name else default_name
    mime = infer_mime_type(body.render_mode, filename)
    uri = f"inline://{space['space_id']}/e{art_epoch}/{artifact_id}"
    size_bytes = len(content.encode("utf-8"))
    meta = {
        "raw_sha256": sha,
        "description": body.description.strip(),
        **({"summary": body.summary.strip()} if body.summary.strip() else {}),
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
            artifact_id,
            space["space_id"],
            art_epoch,
            task_id,
            lids,
            uri,
            body.render_mode,
            filename,
            size_bytes,
            series_id,
            version,
            parent_id,
            body.title.strip(),
            mime,
            sha,
            body.render_mode,
            content,
            json.dumps(meta),
        ),
    )
    hub.publish_space_event(
        space["space_id"],
        "artifact",
        epoch=art_epoch,
        thread_root_id=root_id,
        vis_epoch=art_epoch,
        vis_labels=lids,
        conn=conn,
    )
    return {
        "artifact_id": artifact_id,
        "series_id": series_id,
        "version": version,
        "parent_artifact_id": parent_id,
        "title": body.title.strip(),
        "name": filename,
        "render_mode": body.render_mode,
        "mime_type": mime,
        "size_bytes": size_bytes,
        "content_sha256": sha,
        "label_ids": lids,
    }


def _save_task_artifact(
    task_id: str,
    body: TaskArtifactCreateIn,
    conn,
    task,
    space,
    min_ep,
    permitted,
    content,
    sha,
    lids,
    series_id: str | None,
    version,
    parent_id: str | None,
    parent: dict | None,
) -> dict:

    art_epoch = int(task["epoch"])
    if parent is not None:
        if parent["kind"] in ("diagram", "scenario"):
            raise HTTPException(
                400,
                f"cannot create a {body.render_mode} artifact version in a {parent['kind']} series",
            )
        if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
            raise HTTPException(404, "unknown parent artifact")
        if not label_set_readable(parent["label_ids"], permitted):
            raise HTTPException(404, "unknown parent artifact")
        series_id = parent["series_id"]
        if body.parent_artifact_id:
            refuse_if_newer(conn, task, space, parent, min_ep, permitted)
        conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
        locked = conn.execute(
            "select max(version) as mv from artifact where series_id = %s",
            (series_id,),
        ).fetchone()
        version = int(locked["mv"] or 1) + 1
        parent_id = parent["artifact_id"]
        lids = sorted(set(lids) | set(parent["label_ids"] or []))
        if space["kind"] == "private":
            art_epoch = min(art_epoch, int(parent["epoch"]))
    new = _NewVersion(content, sha, lids, series_id, version, parent_id, art_epoch)
    return _store_task_artifact(task_id, body, conn, task, space, new)


def _read_task_artifact(task_id: str, artifact_id: str, db) -> dict:
    _reject_nul(artifact_id)
    with db.tx() as conn:
        task, space, min_ep, permitted = active_task(conn, task_id)
        blocked_pol = check_tool_policy_allowed(conn, task, space, "artifacts.read")
        if blocked_pol:
            raise HTTPException(403, blocked_pol)

        art = conn.execute(
            "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
            (artifact_id, space["space_id"]),
        ).fetchone()
        if not art:
            raise HTTPException(404, "unknown artifact")
        if art.get("classification_state", "ready") != "ready":
            raise HTTPException(404, "unknown artifact")
        if space["kind"] == "private" and (art["epoch"] < min_ep or art["epoch"] > task["epoch"]):
            raise HTTPException(404, "unknown artifact")
        if not label_set_readable(art["label_ids"], permitted):
            raise HTTPException(404, "unknown artifact")

        rmode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
        found = load_comments(
            conn,
            space["space_id"],
            [art["series_id"]],
            min_epoch=min_ep,
            readers=[permitted],
            open_only=True,
        )[:MAX_AGENT_COMMENTS]
        open_comments = [for_agent(c) for c in found]
        taint_lids = set(art["label_ids"] or []) | comment_labels(found)
        if not taint_lids:
            taint_lids.add(int(intern_label(conn, Label.of([], []))))
        sorted_lids = sorted(taint_lids)
        for idx, lid in enumerate(sorted_lids):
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
                    json.dumps({"kind": "artifact", "title": art.get("title") or art["name"]})
                    if idx == 0
                    else "{}",
                ),
            )
        chunks: list[dict] = []
        if art.get("inline_content") is None:
            chunks = conn.execute(
                "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord limit 40",
                (artifact_id,),
            ).fetchall()
        return {
            "artifact_id": art["artifact_id"],
            "series_id": art["series_id"],
            "version": art["version"],
            "title": art.get("title") or art["name"],
            "name": art["name"],
            "render_mode": rmode,
            "content_sha256": art.get("content_sha256") or "",
            "inline_content": art.get("inline_content"),
            "open_comments": open_comments,
            "chunks": chunks,
            "label_ids": sorted_lids,
        }


def _create_task_artifact(task_id: str, body: TaskArtifactCreateIn, db) -> dict:
    _reject_nul(
        body.series_id, body.parent_artifact_id, body.title, body.name, body.description, body.summary
    )
    if not _has_visible_text(body.title):
        raise HTTPException(400, "artifact title cannot be empty")
    with db.tx() as conn:
        task, space, min_ep, permitted = active_task(conn, task_id)
        blocked_pol = check_tool_policy_allowed(conn, task, space, "artifacts.create")
        if blocked_pol:
            raise HTTPException(403, blocked_pol)

        content, sha = _sanitize_content(
            conn,
            body.render_mode,
            body.content,
            body.title,
            body.name or "",
            body.description,
            body.summary,
        )
        from session_svc.governance.content_guard.checking import classify_and_check_room_content

        lids = _task_taint_labels(conn, task, space)
        lids = classify_and_check_room_content(
            conn,
            space=space,
            actor=None,
            texts=[body.title, body.name or "", body.description, body.summary, content],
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
            raise HTTPException(403, "task taint labels exceed current room epoch")

        series_id: str | None = None
        version = 1
        parent_id: str | None = None
        parent: dict | None = None
        if body.parent_artifact_id:
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                (body.parent_artifact_id, space["space_id"]),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "unknown parent artifact")
        elif body.series_id:
            parent = conn.execute(
                """
                    select * from artifact
                    where series_id = %s and space_id = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                (body.series_id, space["space_id"]),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "unknown artifact series")

        return _save_task_artifact(
            task_id,
            body,
            conn,
            task,
            space,
            min_ep,
            permitted,
            content,
            sha,
            lids,
            series_id,
            version,
            parent_id,
            parent,
        )


def add_agent_artifacts_routes(router: APIRouter, db) -> None:
    @router.get("/v1/tasks/{task_id}/artifacts/{artifact_id}")
    def read_task_artifact(task_id: str, artifact_id: str, _=AgentsOrCoreCaller) -> dict:
        """Read an existing room artifact's inline content + open review comments inside the task's IFC envelope (HIGH 5).

        Records read_log taint for the artifact AND visible open comments BEFORE returning.
        """
        return _read_task_artifact(task_id, artifact_id, db)

    @router.post("/v1/tasks/{task_id}/artifacts", status_code=201)
    def create_task_artifact(task_id: str, body: TaskArtifactCreateIn, _=AgentsOrCoreCaller) -> dict:
        """Create a versioned interactive artifact (chart, HTML, SVG, Mermaid, Markdown) inside the task's IFC envelope."""
        return _create_task_artifact(task_id, body, db)
