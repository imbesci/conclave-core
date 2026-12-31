from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.calculators.library.access import require_active_human
from session_svc.diagrams.versions import _require_active_task
from session_svc.documents.artifacts.content_validation import _task_taint_labels, _validate_clean_strings
from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.room_files import log_reads
from session_svc.pages.access import _page, _require_enabled, _version
from session_svc.pages.libraries import check_scripts
from session_svc.pages.schemas import LIBRARIES_FEATURE, NOT_FOUND, AgentPublishIn, AgentsOrCoreCaller
from session_svc.pages.versions import _labels_for, _save_version


def add_agent_pages_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/pages")
    def agent_list_pages(task_id: str, q: str = "", _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`pages.list`: list active pages published in this session that the task may read."""
        from session_svc.files.uploads.router import _escape_ilike
        from session_svc.platform_tools.task_access import is_alone

        with db.tx() as conn:
            task, space, min_epoch, permitted = _require_active_task(conn, task_id, "pages.list")
            _require_enabled(conn, task["requested_by"], space["space_id"])
            alone = is_alone(conn, space)
            needle = q.strip()
            like = f"%{_escape_ilike(needle)}%" if needle else ""
            rows = conn.execute(
                """select p.page_id, p.owner_id, p.audience, p.current_version, p.updated_at,
                          v.title, v.description, v.epoch, v.label_ids, v.note
                   from shared_page p
                   join shared_page_version v
                     on v.page_id = p.page_id and v.version = p.current_version
                   where p.space_id = %(space)s and p.archived_at is null
                     and (p.audience <> 'owner' or (%(alone)s and p.owner_id = %(owner)s))
                     and (%(kind)s <> 'private' or (v.epoch >= %(min_ep)s and v.epoch <= %(max_ep)s))
                     and v.label_ids <@ %(permitted)s::int[]
                     and (%(like)s = '' or v.title ilike %(like)s escape '\\' or coalesce(v.description, '') ilike %(like)s escape '\\')
                   order by p.updated_at desc, p.page_id asc
                   limit 50""",
                {
                    "space": space["space_id"],
                    "alone": alone,
                    "owner": task["requested_by"],
                    "kind": space["kind"],
                    "min_ep": min_epoch,
                    "max_ep": int(task["epoch"]),
                    "permitted": sorted(permitted),
                    "like": like,
                },
            ).fetchall()
            items: list[dict[str, Any]] = []
            reads: list[tuple[str, list[int], dict[str, Any]]] = []
            for r in rows:
                items.append(
                    {
                        "page_id": r["page_id"],
                        "title": r["title"],
                        "description": r["description"],
                        "version": r["current_version"],
                        "audience": r["audience"],
                        "owner_id": r["owner_id"],
                        "url": f"/a/{r['page_id']}",
                        "updated_at": r["updated_at"],
                    }
                )
                reads.append(
                    (r["page_id"], list(r["label_ids"] or []), {"kind": "page", "title": r["title"]})
                )
            if reads:
                log_reads(conn, task, "artifacts", reads)
            return {"pages": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/pages", status_code=201)
    def agent_publish(task_id: str, body: AgentPublishIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`pages.publish`: a page for the person who asked, or the next version of theirs. It can't share one."""
        _validate_clean_strings(body.model_dump())
        with db.tx() as conn:
            task, space, _min, _permitted = _require_active_task(conn, task_id, "pages.publish")
            require_active_human(conn, task["requested_by"])
            _require_enabled(conn, task["requested_by"], space["space_id"])
            check_scripts(
                body.html,
                libraries=is_feature_enabled(
                    conn, LIBRARIES_FEATURE, task["requested_by"], space_id=space["space_id"]
                ),
            )
            labels = _labels_for(
                conn,
                space=space,
                epoch=int(task["epoch"]),
                actor=None,
                texts=[body.html, body.title, body.description, body.note],
                existing=_task_taint_labels(conn, task, space),
            )
            epoch, labels, _root = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=labels, task=task
            )
            return _save_version(
                conn,
                space_id=space["space_id"],
                owner=task["requested_by"],
                page_id=body.page_id,
                title=body.title,
                description=body.description,
                html=body.html,
                epoch=epoch,
                label_ids=labels,
                note=body.note,
                task_id=task_id,
                audience="owner" if body.only_me else None,
            )

    @router.get("/v1/tasks/{task_id}/pages/{page_id}")
    def agent_read(task_id: str, page_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`pages.read`: the newest version's HTML, to change it. Only pages of this session, by the session's rules."""
        from session_svc.platform_tools.task_access import is_alone

        with db.tx() as conn:
            task, space, min_epoch, permitted = _require_active_task(conn, task_id, "pages.read")
            page = _page(conn, page_id)
            ver = _version(conn, page_id, page["current_version"])
            if (
                page["space_id"] != space["space_id"]
                or page["archived_at"]
                or (
                    page["audience"] == "owner"
                    and (not is_alone(conn, space) or page["owner_id"] != task["requested_by"])
                )
                or (space["kind"] == "private" and not min_epoch <= ver["epoch"] <= task["epoch"])
                or not label_set_readable(ver["label_ids"], permitted)
            ):
                raise HTTPException(404, NOT_FOUND)
            html = conn.execute(
                "select html from shared_page_version where page_id = %s and version = %s",
                (page_id, ver["version"]),
            ).fetchone()["html"]
            log_reads(
                conn,
                task,
                "artifacts",
                [(page_id, ver["label_ids"], {"kind": "page", "title": ver["title"]})],
            )
            return {
                "page_id": page_id,
                "title": ver["title"],
                "description": ver["description"],
                "version": ver["version"],
                "url": f"/a/{page_id}",
                "html": html,
                "label_ids": ver["label_ids"],
            }
