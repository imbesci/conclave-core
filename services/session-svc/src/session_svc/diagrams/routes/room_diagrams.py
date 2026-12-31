from __future__ import annotations

from copy import deepcopy
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.diagrams.access import (
    DIAGRAM_KIND,
    _list_item,
    _require_viewer_diagram,
    _require_viewer_space,
)
from session_svc.diagrams.copying import room_for_new_diagram
from session_svc.diagrams.model import limits, merging, templates, validation
from session_svc.diagrams.schemas import HumanDiagramCreateIn
from session_svc.diagrams.versions import _insert_diagram_version, _serialize_diagram, _visible_versions
from session_svc.documents.versioned_artifacts import latest_in_own_rooms
from session_svc.spaces.membership.lookups import _principal


def _list_space_diagrams(
    space_id: str, viewer: str, q: str | None, limit: int, db: Database
) -> list[dict[str, Any]]:
    validation.validate_diagram_payload(viewer, q)
    bounded_limit = max(1, min(limit, 100))
    needle = (q or "").strip().casefold()
    with db.tx() as conn:
        space, mem, mine = _require_viewer_space(conn, space_id, viewer)
        min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
        rows = conn.execute(
            """
                select artifact_id, series_id, version, title, epoch, task_id, uploaded_by, meta, label_ids, created_at
                from artifact
                where space_id = %s and kind = %s and epoch >= %s
                order by series_id, version desc, created_at desc
                """,
            (space_id, DIAGRAM_KIND, min_ep),
        ).fetchall()
        latest_by_series: dict[str, dict[str, Any]] = {}
        counts: dict[str, int] = {}
        for r in rows:
            if not label_set_readable(r["label_ids"], mine):
                continue
            sid = r["series_id"]
            counts[sid] = counts.get(sid, 0) + 1
            if sid not in latest_by_series:
                latest_by_series[sid] = dict(r)
        items: list[dict[str, Any]] = []
        for sid, r in latest_by_series.items():
            meta = r["meta"] if isinstance(r["meta"], dict) else {}
            title = r["title"] or ""
            desc = str(meta.get("description") or "")
            if needle and needle not in title.casefold() and needle not in desc.casefold():
                continue
            items.append(_list_item(r, space_id, space["name"], counts[sid]))
        items.sort(key=lambda x: x["created_at"], reverse=True)
        return items[:bounded_limit]


def _create_human_diagram(space_id: str, body: HumanDiagramCreateIn, db: Database) -> dict[str, Any]:
    validation.validate_diagram_payload(
        body.created_by, body.template_id, body.title, body.description, body.document
    )
    if body.template_id and body.document is not None:
        raise HTTPException(400, "provide either template_id or document, not both")

    if body.document is not None:
        raw_doc = deepcopy(body.document)
        if body.title and body.title.strip():
            raw_doc["title"] = body.title.strip()
        if body.description is not None:
            raw_doc["description"] = body.description.strip()
    else:
        tpl = templates.get_template(body.template_id or "blank")
        if not tpl:
            raise HTTPException(404, "unknown diagram template")
        raw_doc = deepcopy(tpl["document"])
        if body.title and body.title.strip():
            raw_doc["title"] = body.title.strip()
        if body.description is not None:
            raw_doc["description"] = body.description.strip()

    try:
        doc, warnings = merging.normalize_document(
            raw_doc, fallback_title=body.title or "Untitled diagram", strip_deleted=True
        )
    except limits.DiagramProblems as exc:
        raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

    with db.tx() as conn:
        space, mem, mine, lids = room_for_new_diagram(
            conn,
            space_id,
            body.created_by,
            doc,
            raw_input=body.document,
            extra=(body.title or "", body.description or ""),
        )
        actor = _principal(conn, body.created_by)
        art = _insert_diagram_version(
            conn,
            space=space,
            epoch=int(space["current_epoch"]),
            doc=doc,
            label_ids=lids,
            actor_id=body.created_by,
            actor_name=actor.get("display_name") or body.created_by,
            uploaded_by=body.created_by,
            template_id=body.template_id or ("blank" if body.document is None else None),
            post_message=body.post_message,
        )
        versions = _visible_versions(conn, space, mem, art["series_id"], mine)
        return _serialize_diagram(space, art, versions, warnings=warnings)


def add_room_diagrams_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/diagrams/templates")
    def get_templates(_=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        return templates.list_templates()

    @router.get("/v1/diagrams")
    def list_my_diagrams(
        viewer: str, q: str | None = None, limit: int = 100, _=EdgeOrCoreCaller
    ) -> list[dict[str, Any]]:
        """List the latest visible version of every diagram in all open rooms ``viewer`` is in."""
        validation.validate_diagram_payload(viewer, q)
        with db.tx() as conn:
            rows = latest_in_own_rooms(
                conn, viewer=viewer, kind=DIAGRAM_KIND, needle=q or "", limit=max(1, min(limit, 200))
            )
            return [_list_item(r, r["space_id"], r["space_name"], int(r["version_count"])) for r in rows]

    @router.get("/v1/spaces/{space_id}/diagrams")
    def list_space_diagrams(
        space_id: str,
        viewer: str,
        q: str | None = None,
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> list[dict[str, Any]]:
        return _list_space_diagrams(space_id, viewer, q, limit, db)

    @router.post("/v1/spaces/{space_id}/diagrams", status_code=201)
    def create_human_diagram(space_id: str, body: HumanDiagramCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        return _create_human_diagram(space_id, body, db)

    @router.get("/v1/diagrams/{diagram_id}")
    def get_diagram(diagram_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        validation.validate_diagram_payload(diagram_id, viewer)
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_diagram(conn, diagram_id, viewer)
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return _serialize_diagram(space, art, versions)
