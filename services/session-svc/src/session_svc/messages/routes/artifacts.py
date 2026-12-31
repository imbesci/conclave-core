from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity, new_id, require_app_caller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.messages import visible_artifact_scope
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.documents.artifacts.render_modes import (
    effective_render_mode,
    infer_mime_type,
    infer_render_mode,
)
from session_svc.documents.artifacts.versions import refuse_if_newer
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.live.hub.live_hub import hub
from session_svc.messages.feed import _same_run_file
from session_svc.messages.schemas import ArtifactIn
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.child_tasks import LEFT_BY_UNFINISHED_CHILD
from session_svc.spaces.membership.lookups import _space


def add_artifacts_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/artifacts")
    def create_artifact(body: ArtifactIn, _=ServiceCaller) -> dict:
        from session_svc.files.uploads.room_files import _room_file_min_epoch

        artifact_id = new_id("art")
        rmode = body.render_mode or infer_render_mode(body.kind, body.name)
        mime = body.mime_type or infer_mime_type(rmode, body.name)
        title = (body.title or body.name).strip()[:160]
        with db.tx() as conn:
            space = _space(conn, body.space_id, for_update=False)
            min_ep = _room_file_min_epoch(conn, space)
            series_id = artifact_id
            version = 1
            parent_id: str | None = None
            lids = list(body.label_ids)
            parent: dict | None = None
            if body.parent_artifact_id:
                parent = conn.execute(
                    "select artifact_id, series_id, version, epoch, label_ids from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                    (body.parent_artifact_id, body.space_id),
                ).fetchone()
                if not parent:
                    raise HTTPException(404, "unknown parent artifact")
                if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > body.epoch):
                    raise HTTPException(404, "unknown parent artifact")
                run = conn.execute(
                    "select root_task_id from task where task_id = %s and space_id = %s",
                    (body.task_id, body.space_id),
                ).fetchone()
                ep = epoch_info(conn, body.space_id, body.epoch)
                refuse_if_newer(
                    conn,
                    {"epoch": body.epoch, "root_task_id": run["root_task_id"] if run else None},
                    space,
                    parent,
                    min_ep,
                    set(ep["permitted_label_ids"]) if ep else set(),
                    stored_file=True,
                )
            elif body.series_id:
                parent = conn.execute(
                    """
                    select artifact_id, series_id, epoch, label_ids
                    from artifact
                    where series_id = %s and space_id = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (body.series_id, body.space_id),
                ).fetchone()
                if not parent:
                    raise HTTPException(404, "unknown artifact series")
                if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > body.epoch):
                    raise HTTPException(404, "unknown artifact series")
            elif body.revise_same_name and body.task_id:
                parent = _same_run_file(conn, body, min_ep)
            art_epoch = int(body.epoch)
            if parent is not None:
                series_id = parent["series_id"]
                conn.execute(
                    "select artifact_id from artifact where series_id = %s order by artifact_id for update",
                    (series_id,),
                )
                still_live = conn.execute(
                    "select 1 from artifact where artifact_id = %s and deleted_at is null",
                    (parent["artifact_id"],),
                ).fetchone()
                if not still_live:
                    raise HTTPException(404, "unknown parent artifact")
                max_row = conn.execute(
                    "select max(version) as mv from artifact where series_id = %s", (series_id,)
                ).fetchone()
                version = int(max_row["mv"] or 1) + 1
                parent_id = parent["artifact_id"]
                lids = sorted(set(lids) | set(parent["label_ids"] or []))
                if space["kind"] == "private":
                    art_epoch = min(art_epoch, int(parent["epoch"]))
            art_task = (
                conn.execute(
                    "select task_id, root_task_id, thread_root_id from task where task_id = %s and space_id = %s",
                    (body.task_id, body.space_id),
                ).fetchone()
                if body.task_id
                else None
            )
            if art_task is not None:
                from session_svc.spaces.membership.task_context import _context_label_set

                lids = sorted(set(lids) | set(_context_label_set(conn, art_task)))
                for pm in conn.execute(
                    "select label_ids from message where task_id = %s and kind = 'task'",
                    (art_task["root_task_id"],),
                ).fetchall():
                    lids = sorted(set(lids) | {int(x) for x in (pm.get("label_ids") or [])})
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=[body.name, title, *extract_text_values(body.meta)],
                existing_label_ids=lids,
                epoch=art_epoch,
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )
            art_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=art_epoch, label_ids=lids, task=art_task
            )
            sha = body.content_sha256 or str(body.meta.get("raw_sha256") or "")
            conn.execute(
                """insert into artifact (
                       artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                       series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, meta
                   )
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    artifact_id,
                    body.space_id,
                    art_epoch,
                    body.task_id,
                    lids,
                    body.uri,
                    body.kind,
                    body.name,
                    body.size_bytes,
                    series_id,
                    version,
                    parent_id,
                    title,
                    mime,
                    sha,
                    rmode,
                    json.dumps(body.meta or {}),
                ),
            )
            hub.publish_space_event(
                body.space_id,
                "artifact",
                epoch=art_epoch,
                thread_root_id=root_id,
                vis_epoch=art_epoch,
                vis_labels=lids,
                conn=conn,
            )
        return {"artifact_id": artifact_id, "series_id": series_id, "version": version, "render_mode": rmode}

    @router.get("/v1/artifacts/{artifact_id}")
    def get_artifact(
        artifact_id: str,
        viewer: str | None = None,
        task_id: str | None = None,
        to_revise: bool = False,
        caller: ServiceIdentity = ServiceCaller,
    ) -> dict:
        """``to_revise``, with ``task_id``: refuse as saving a new version of this one would, so that a caller can ask before
        it stores a file that nothing would point to."""
        if viewer:
            require_app_caller(caller)
        with db.tx() as conn:
            if viewer:
                row, space, min_epoch, mine = visible_artifact_scope(conn, artifact_id, viewer)
                item = dict(row)
                item["render_mode"] = effective_render_mode(
                    item.get("render_mode"), item["kind"], item["name"]
                )
                if item.get("parent_artifact_id"):
                    par = conn.execute(
                        "select epoch, label_ids from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                        (item["parent_artifact_id"], row["space_id"]),
                    ).fetchone()
                    if not par or par["epoch"] < min_epoch or not label_set_readable(par["label_ids"], mine):
                        item["parent_artifact_id"] = None
                row = item
            else:
                row = conn.execute(
                    "select * from artifact where artifact_id = %s and deleted_at is null",
                    (artifact_id,),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "unknown artifact")
            if task_id:
                task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
                if not task or task["space_id"] != row["space_id"] or task["status"] != "running":
                    raise HTTPException(404, "unknown artifact")
                space = _space(conn, row["space_id"], for_update=False)
                ep = epoch_info(conn, space["space_id"], task["epoch"])
                if not ep or (ep["end_reason"] == "revocation"):
                    raise HTTPException(404, "unknown artifact")
                min_epoch = 0
                if space["kind"] == "private":
                    min_row = conn.execute(
                        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
                        (space["space_id"],),
                    ).fetchone()
                    min_epoch = int(min_row["m"]) if min_row else 0
                    if row["epoch"] < min_epoch or row["epoch"] > task["epoch"]:
                        raise HTTPException(404, "unknown artifact")
                if not label_set_readable(row["label_ids"], set(ep["permitted_label_ids"])):
                    raise HTTPException(404, "unknown artifact")
                if row.get("classification_state", "ready") != "ready":
                    raise HTTPException(404, "unknown artifact")
                if (
                    row.get("uploaded_by") is not None
                    and check_tool_policy_allowed(
                        conn,
                        task,
                        space,
                        "room_files.read",
                        check_scope=False,
                        enforce_promoted_approval=False,
                    )
                    is not None
                ):
                    raise HTTPException(403, "room_files is disabled by policy")
                if to_revise:
                    refuse_if_newer(
                        conn, task, space, row, min_epoch, set(ep["permitted_label_ids"]), stored_file=True
                    )
            return row

    @router.get("/v1/spaces/{space_id}/artifacts")
    def list_artifacts(space_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            space_row, min_epoch, mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            rows = conn.execute(
                f"""select a.* from artifact a left join task t on t.task_id = a.task_id
                    where a.space_id = %s and a.epoch >= %s and a.deleted_at is null
                      and (a.classification_state = 'ready' or a.uploaded_by = %s)
                      and not {LEFT_BY_UNFINISHED_CHILD}
                    order by a.created_at desc""",
                (space_id, min_epoch, viewer),
            ).fetchall()
            visible_rows = [r for r in rows if label_set_readable(r["label_ids"], mine)]
            visible_ids = {r["artifact_id"] for r in visible_rows}
            scenario_series_ids = {
                r.get("series_id") or r["artifact_id"] for r in visible_rows if r["kind"] == "scenario"
            }
            can_remove_by_series: dict[str, bool] = {}
            if scenario_series_ids:
                from session_svc.access.viewer_access.calculators import (
                    can_remove_room_calculator,
                    series_origin_creators,
                )

                origin_by_series = series_origin_creators(
                    conn, space_id, scenario_series_ids, kind="scenario"
                )
                can_remove_by_series = {
                    sid: can_remove_room_calculator(conn, space_row, origin_by_series.get(sid), viewer)
                    for sid in scenario_series_ids
                }
            out: list[dict] = []
            for r in visible_rows:
                item = dict(r)
                rmode = effective_render_mode(item.get("render_mode"), item["kind"], item["name"])
                item["render_mode"] = rmode
                item["mime_type"] = item.get("mime_type") or infer_mime_type(rmode, item["name"])
                item["title"] = item.get("title") or item["name"]
                if item["kind"] == "scenario":
                    sid = item.get("series_id") or item["artifact_id"]
                    item["can_remove"] = can_remove_by_series.get(sid, False)
                if item.get("parent_artifact_id") not in visible_ids:
                    item["parent_artifact_id"] = None
                ic = item.get("inline_content")
                if not (rmode == "chart" and isinstance(ic, str) and len(ic) <= 24_000):
                    item.pop("inline_content", None)
                out.append(item)
            return out
