from __future__ import annotations

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import groups_of, intern_label
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.platform_tools.reading.common import _call_edge, _require_task_tool
from session_svc.platform_tools.reading.schemas import DigestListIn, FileSourceBrowseIn
from session_svc.platform_tools.reading.shared_folders import _browse_local_folder
from session_svc.platform_tools.task_access import NOT_PRIVATE, acting_for_task, check_person, is_alone
from session_svc.spaces.epochs import epoch_info


def add_file_sources_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/file-sources")
    def list_file_sources_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "file_sources.list")
            who = check_person(conn, task, space, "file_sources.list")
            groups = sorted(groups_of(conn, who.principal_id))
            rows = conn.execute(
                """select f.source_id, f.kind, f.name, f.kind = 'folder' or s.principal_id is not null as connected,
                          coalesce(s.account, '') as account
                   from file_source f
                   left join encrypted_secret s
                     on s.scope_kind = 'file_source_user' and s.file_source_id = f.source_id and s.principal_id = %s
                   where f.enabled and (f.allowed_groups = '{}' or f.allowed_groups && %s)
                   order by f.name""",
                (who.principal_id, groups),
            ).fetchall()
            return {"sources": rows, "count": len(rows)}

    @router.post("/v1/tasks/{task_id}/file-sources/{source_id}/browse")
    def browse_file_source_for_task(
        task_id: str, source_id: str, body: FileSourceBrowseIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, permitted = _require_task_tool(conn, task_id, "file_sources.browse")
            who = check_person(conn, task, space, "file_sources.browse")
            src = conn.execute(
                "select * from file_source where source_id = %s and enabled", (source_id,)
            ).fetchone()
            if not src or (
                src["allowed_groups"]
                and not set(src["allowed_groups"]) & set(groups_of(conn, who.principal_id))
            ):
                raise HTTPException(404, "this file source isn't available to you")
            if src["kind"] == "microsoft" and not is_alone(conn, space):
                raise HTTPException(
                    403,
                    "Browsing a personal Microsoft 365 file source is restricted to private personal sessions.",
                )
            src_labels: list[int] = []
            if src["allowed_groups"]:
                src_lid = intern_label(conn, Label.of(any_of=list(src["allowed_groups"])))
                ep_now = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
                live_permitted = set(ep_now["permitted_label_ids"]) if ep_now else permitted
                if not label_set_readable([src_lid], live_permitted):
                    raise HTTPException(
                        403,
                        "This file source carries group restrictions that not everyone in this room may see.",
                    )
                src_labels = [src_lid]
            src_kind = src["kind"]
            src_settings = src["settings"] or {}
            log_reads(
                conn,
                task,
                "file_sources",
                [
                    (
                        f"{source_id}:{body.at}",
                        src_labels,
                        {"kind": "passage", "title": src["name"], "untrusted": True},
                    )
                ],
            )
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/file-sources/{source_id}/browse",
            payload={"viewer": who.principal_id, "at": body.at, "q": body.query, "more": body.more},
        )
        if edge_res:
            return {"source_id": source_id, "name": src["name"], **edge_res, "label_ids": src_labels}
        if src_kind == "folder":
            return {
                "source_id": source_id,
                "name": src["name"],
                **_browse_local_folder(str(src_settings.get("path") or ""), body.at, body.query),
                "label_ids": src_labels,
            }
        raise HTTPException(
            502, "Microsoft 365 file browsing requires edge-api (CONCLAVE_EDGE_URL) to be configured."
        )

    @router.post("/v1/tasks/{task_id}/digest/list")
    def list_digest_for_task(task_id: str, body: DigestListIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "digest.list")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            viewer = acting.reach.principal_id
            pref = conn.execute(
                "select extras from user_preference where principal_id = %s", (viewer,)
            ).fetchone()
            saved_sens = 50
            if (
                pref
                and isinstance(pref.get("extras"), dict)
                and isinstance(pref["extras"].get("digest_sensitivity"), int)
            ):
                saved_sens = pref["extras"]["digest_sensitivity"]
            threshold = body.min_score if body.min_score is not None else saved_sens
            rows = conn.execute(
                """select d.item_id, d.space_id, s.name as space_name, d.title, d.summary, d.source_name,
                          d.source_url, d.relevance_score, d.tags, d.suggested_action, d.created_at,
                          d.label_ids, coalesce(us.status, d.status) as status
                   from digest_item d
                   join space s on s.space_id = d.space_id
                   join space_member sm on sm.space_id = d.space_id and sm.principal_id = %s
                   left join digest_user_state us on us.item_id = d.item_id and us.principal_id = %s
                   where (d.principal_id is null or d.principal_id = %s)
                     and (s.kind <> 'private' or d.epoch >= sm.joined_epoch)
                     and d.label_ids <@ %s::int[]
                   order by d.created_at desc limit 200""",
                (viewer, viewer, viewer, sorted(acting.reach.labels)),
            ).fetchall()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                st = r["status"]
                if body.status == "active":
                    if st not in ("active", "saved") or int(r["relevance_score"]) < threshold:
                        continue
                elif body.status != "all" and st != body.status:
                    continue
                seen_labels.update(int(x) for x in (r["label_ids"] or []))
                items.append({k: v for k, v in r.items() if k != "label_ids"})
                if len(items) >= body.limit:
                    break
            if items:
                log_reads(
                    conn,
                    task,
                    "digest",
                    [
                        (
                            "digest_list",
                            sorted(seen_labels),
                            {"kind": "passage", "title": "Daily Digest", "untrusted": True},
                        )
                    ],
                )
            return {
                "items": items,
                "count": len(items),
                "sensitivity": threshold,
                "label_ids": sorted(seen_labels),
            }
