from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import require_caller_roles
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact_scope
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.diagrams.model import describing
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.documents.versioned_artifacts import build_version_meta, safe_artifact_filename

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


DIAGRAM_KIND = "diagram"


DIAGRAM_MIME = "application/vnd.conclave.diagram+json"


MAX_DIAGRAM_BYTES = 1_500_000


_META_COLS = (
    "artifact_id, space_id, series_id, version, epoch, label_ids, kind, title, "
    "parent_artifact_id, task_id, uploaded_by, meta, created_at"
)


def _scan_diagram_dlp(
    conn,
    *,
    raw_input: Any = None,
    doc: dict[str, Any] | None = None,
    elements: list[dict[str, Any]] | None = None,
    extra: tuple[str, ...] = (),
    context: str = "diagram content",
) -> None:
    corpus = describing.dlp_scan_corpus(
        raw_input=raw_input,
        canonical_doc=doc,
        elements=elements,
        extra=extra,
    )
    if not corpus:
        return
    hit = _scan_inline_dlp(conn, *corpus)
    if hit:
        raise HTTPException(400, f"{context} blocked by data loss prevention policy ({hit})")


def _filename(title: str) -> str:
    return safe_artifact_filename(title, "diagram", ".excalidraw")


def _build_meta(
    doc: dict[str, Any],
    *,
    sha: str,
    saved_by: str,
    saved_by_name: str,
    save_note: str = "",
    author_role: str | None = None,
    template_id: str | None = None,
) -> dict[str, Any]:
    sem = describing.summarize_semantic(doc)
    return build_version_meta(
        sha=sha,
        description=doc.get("description", ""),
        saved_by=saved_by,
        saved_by_name=saved_by_name,
        save_note=save_note,
        author_role=author_role,
        template_id=template_id,
        extra={
            "engine": "excalidraw",
            "node_count": sem["node_count"],
            "edge_count": sem["edge_count"],
            "frame_count": sem["frame_count"],
            "element_count": sem["element_count"],
            "preview": describing.build_preview(doc),
        },
    )


def _require_viewer_space(conn, space_id: str, viewer: str):
    space, min_ep, mine = room_scope(conn, space_id, viewer)
    mem = {"joined_epoch": min_ep}
    return space, mem, mine


def _list_item(r: dict[str, Any], space_id: str, space_name: str, version_count: int) -> dict[str, Any]:
    """One diagram as the lists show it: ``r`` is its latest version that the viewer may read."""
    meta = r["meta"] if isinstance(r["meta"], dict) else {}
    return {
        "diagram_id": r["artifact_id"],
        "series_id": r["series_id"],
        "space_id": space_id,
        "space_name": space_name,
        "version": int(r["version"]),
        "version_count": version_count,
        "title": r["title"] or "",
        "description": str(meta.get("description") or ""),
        "node_count": int(meta.get("node_count") or 0),
        "edge_count": int(meta.get("edge_count") or 0),
        "element_count": int(meta.get("element_count") or 0),
        "saved_by": meta.get("saved_by") or r["uploaded_by"],
        "saved_by_name": meta.get("saved_by_name") or "",
        "author_role": meta.get("author_role"),
        "template_id": meta.get("template_id"),
        "created_at": r["created_at"],
    }


def _can_viewer_read_row(space: dict[str, Any], min_ep: int, mine: set[int], row: dict[str, Any]) -> bool:
    if space["kind"] == "private" and int(row["epoch"]) < min_ep:
        return False
    return label_set_readable(row["label_ids"], mine)


def _can_task_read_row(
    space: dict[str, Any], task: dict[str, Any], min_ep: int, permitted: set[int], row: dict[str, Any]
) -> bool:
    if space["kind"] == "private" and (int(row["epoch"]) < min_ep or int(row["epoch"]) > int(task["epoch"])):
        return False
    return label_set_readable(row["label_ids"], permitted)


def _resolve_diagram_meta(conn, diagram_id: str, *, space_id: str | None = None) -> dict[str, Any] | None:
    """Resolve a diagram by exact artifact_id (or latest in series_id) WITHOUT loading `inline_content` (H2)."""
    if space_id:
        row = conn.execute(
            f"select {_META_COLS} from artifact where artifact_id = %s and space_id = %s and kind = %s",
            (diagram_id, space_id, DIAGRAM_KIND),
        ).fetchone()
        if row:
            return dict(row)
        row = conn.execute(
            f"""
            select {_META_COLS} from artifact
            where series_id = %s and space_id = %s and kind = %s
            order by version desc, created_at desc
            limit 1
            """,
            (diagram_id, space_id, DIAGRAM_KIND),
        ).fetchone()
        return dict(row) if row else None

    row = conn.execute(
        f"select {_META_COLS} from artifact where artifact_id = %s and kind = %s",
        (diagram_id, DIAGRAM_KIND),
    ).fetchone()
    if row:
        return dict(row)
    row = conn.execute(
        f"""
        select {_META_COLS} from artifact
        where series_id = %s and kind = %s
        order by version desc, created_at desc
        limit 1
        """,
        (diagram_id, DIAGRAM_KIND),
    ).fetchone()
    return dict(row) if row else None


def _true_latest_meta(conn, space_id: str, series_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        f"""
        select {_META_COLS} from artifact
        where space_id = %s and series_id = %s and kind = %s
        order by version desc, created_at desc
        limit 1
        """,
        (space_id, series_id, DIAGRAM_KIND),
    ).fetchone()
    return dict(row) if row else None


def _load_inline_elements(conn, artifact_id: str) -> list[dict[str, Any]]:
    row = conn.execute(
        "select inline_content from artifact where artifact_id = %s", (artifact_id,)
    ).fetchone()
    if not row or not row["inline_content"]:
        return []
    doc = json.loads(row["inline_content"])
    els = doc.get("elements")
    return els if isinstance(els, list) else []


def _require_viewer_diagram_meta(conn, diagram_id: str, viewer: str):
    """Authorize viewer access to a diagram using narrow metadata columns and uniform 404 detail (H2, M2)."""
    art = _resolve_diagram_meta(conn, diagram_id)
    if not art:
        raise HTTPException(404, "diagram not found")
    try:
        space, min_ep, mine = room_scope(conn, art["space_id"], viewer)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise HTTPException(404, "diagram not found") from exc
        raise
    if not _can_viewer_read_row(space, min_ep, mine, art):
        raise HTTPException(404, "diagram not found")
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "diagrams", viewer, space_id=space["space_id"]):
        raise HTTPException(403, "Collaborative diagrams are disabled by feature flag policy.")
    return space, {"joined_epoch": min_ep}, art, mine


def _require_viewer_diagram(conn, diagram_id: str, viewer: str):
    """Authorize viewer access and load full artifact including `inline_content`, normalizing 404 detail (M2)."""
    art_meta = _resolve_diagram_meta(conn, diagram_id)
    if not art_meta:
        raise HTTPException(404, "diagram not found")
    try:
        art, space, min_ep, mine = visible_artifact_scope(
            conn, art_meta["artifact_id"], viewer, space_id=art_meta["space_id"]
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(404, "diagram not found") from exc
        raise
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "diagrams", viewer, space_id=space["space_id"]):
        raise HTTPException(403, "Collaborative diagrams are disabled by feature flag policy.")
    return space, {"joined_epoch": min_ep}, dict(art), mine
