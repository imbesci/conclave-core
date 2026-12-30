"""Collaborative Excalidraw diagrams API: versioned room artifacts, live co-editing SSE/ops, and agent tools.

Every saved diagram version is an `artifact` row (`kind = 'diagram'`, `render_mode = 'diagram'`) storing canonical
Excalidraw v2 JSON in `inline_content`, searchable plain-text summaries in `space_file_chunk`, and compact preview &
counts in `meta`. Shared authoritative live canvas state lives in PostgreSQL (`diagram_live_state`) so multi-pod
EKS replicas and agent `diagrams.read`/`diagrams.update` (`merge_live`) always observe consistent state.

All Conclave governance invariants apply on every read, live op, and write:
* Space membership, private-room `joined_epoch`, and live `viewer_permitted` label checks (C1, C2, M1, M2, M3).
* Monotonic parent + live-room taint (`label_ids`) on revisions + phase-1 `read_log` commit before edit validation.
* Fail-closed DLP scanning across raw input, canonical JSON, tombstones, and split elements (H1).
* WORM audit triggers via transaction-local `conclave.actor` and multi-pod PG `LISTEN/NOTIFY` delta broadcasts.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Iterable
from copy import deepcopy
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from . import diagram_model as dm
from .artifacts_api import _scan_inline_dlp, _task_taint_labels
from .comments_api import comment_labels, load_comments
from .comments_api import for_agent as comments_for_agent
from .config_api import check_tool_policy_allowed
from .content_guard import classify_and_check_room_content
from .diagram_live import MAX_POINTER_COORD, diagram_hub
from .epochs import epoch_info
from .helpers import _principal
from .live import hub, strip_internal
from .room_files import active_task, log_reads
from .stored_files import version_epoch
from .uploads import _division_upload_labels
from .versioned_artifacts import (
    build_version_meta,
    conflict_409,
    insert_inline_artifact_row,
    latest_in_own_rooms,
    prepare_inline_json,
    safe_artifact_filename,
    visible_series_rows,
)
from .viewer_access import effective_thread_visibility, room_scope, visible_artifact_scope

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
    corpus = dm.dlp_scan_corpus(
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
    sem = dm.summarize_semantic(doc)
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
            "preview": dm.build_preview(doc),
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
    row = conn.execute("select inline_content from artifact where artifact_id = %s", (artifact_id,)).fetchone()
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
    from .features import is_feature_enabled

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
    from .features import is_feature_enabled

    if not is_feature_enabled(conn, "diagrams", viewer, space_id=space["space_id"]):
        raise HTTPException(403, "Collaborative diagrams are disabled by feature flag policy.")
    return space, {"joined_epoch": min_ep}, dict(art), mine


def _read_live_state_readonly(conn, true_latest_meta: dict[str, Any]) -> dict[str, Any]:
    """Read authoritative live state for `true_latest_meta` without taking write locks (H3)."""
    series_id = str(true_latest_meta["series_id"])
    row = conn.execute(
        """
        select series_id, space_id, base_artifact_id, base_version, vis_epoch, vis_labels, seq, elements, dirty, dirty_by
        from diagram_live_state
        where series_id = %s
        """,
        (series_id,),
    ).fetchone()
    if row and int(row["base_version"]) == int(true_latest_meta["version"]) and row["base_artifact_id"] == true_latest_meta["artifact_id"]:
        els = row["elements"] if isinstance(row["elements"], list) else []
        return {
            "series_id": series_id,
            "space_id": str(row["space_id"]),
            "base_artifact_id": str(row["base_artifact_id"]),
            "base_version": int(row["base_version"]),
            "vis_epoch": int(row["vis_epoch"]),
            "vis_labels": list(row["vis_labels"] or []),
            "seq": int(row["seq"]),
            "elements": els,
            "dirty": bool(row["dirty"]),
            "dirty_by": str(row["dirty_by"] or ""),
        }
    return {
        "series_id": series_id,
        "space_id": str(true_latest_meta["space_id"]),
        "base_artifact_id": str(true_latest_meta["artifact_id"]),
        "base_version": int(true_latest_meta["version"]),
        "vis_epoch": int(true_latest_meta["epoch"]),
        "vis_labels": list(true_latest_meta["label_ids"] or []),
        "seq": int(row["seq"]) if row else 0,
        "elements": _load_inline_elements(conn, str(true_latest_meta["artifact_id"])),
        "dirty": False,
        "dirty_by": "",
    }


def _lock_or_init_live_state(conn, true_latest_meta: dict[str, Any]) -> dict[str, Any]:
    """Ensure `diagram_live_state` is initialized to `true_latest_meta` and locked FOR UPDATE (caller holds series lock)."""
    series_id = str(true_latest_meta["series_id"])
    row = conn.execute(
        """
        select series_id, space_id, base_artifact_id, base_version, vis_epoch, vis_labels, seq, elements, dirty, dirty_by
        from diagram_live_state
        where series_id = %s
        for update
        """,
        (series_id,),
    ).fetchone()
    if row and int(row["base_version"]) == int(true_latest_meta["version"]) and row["base_artifact_id"] == true_latest_meta["artifact_id"]:
        els = row["elements"] if isinstance(row["elements"], list) else []
        return {
            "series_id": series_id,
            "space_id": str(row["space_id"]),
            "base_artifact_id": str(row["base_artifact_id"]),
            "base_version": int(row["base_version"]),
            "vis_epoch": int(row["vis_epoch"]),
            "vis_labels": list(row["vis_labels"] or []),
            "seq": int(row["seq"]),
            "elements": els,
            "dirty": bool(row["dirty"]),
            "dirty_by": str(row["dirty_by"] or ""),
        }
    base_els = _load_inline_elements(conn, str(true_latest_meta["artifact_id"]))
    up = conn.execute(
        """
        insert into diagram_live_state (
            series_id, space_id, base_artifact_id, base_version,
            vis_epoch, vis_labels, seq, elements, dirty, dirty_by, updated_at
        ) values (%s, %s, %s, %s, %s, %s, 1, %s::jsonb, false, '', now())
        on conflict (series_id) do update set
            base_artifact_id = excluded.base_artifact_id,
            base_version = excluded.base_version,
            vis_epoch = excluded.vis_epoch,
            vis_labels = excluded.vis_labels,
            seq = diagram_live_state.seq + 1,
            elements = excluded.elements,
            dirty = false,
            dirty_by = '',
            updated_at = now()
        returning series_id, space_id, base_artifact_id, base_version, vis_epoch, vis_labels, seq, elements, dirty, dirty_by
        """,
        (
            series_id,
            true_latest_meta["space_id"],
            true_latest_meta["artifact_id"],
            int(true_latest_meta["version"]),
            int(true_latest_meta["epoch"]),
            list(true_latest_meta["label_ids"] or []),
            json.dumps(base_els, ensure_ascii=False, separators=(",", ":")),
        ),
    ).fetchone()
    return {
        "series_id": series_id,
        "space_id": str(up["space_id"]),
        "base_artifact_id": str(up["base_artifact_id"]),
        "base_version": int(up["base_version"]),
        "vis_epoch": int(up["vis_epoch"]),
        "vis_labels": list(up["vis_labels"] or []),
        "seq": int(up["seq"]),
        "elements": up["elements"] if isinstance(up["elements"], list) else base_els,
        "dirty": False,
        "dirty_by": "",
    }


def _visible_versions(
    conn, space: dict[str, Any], mem: dict[str, Any], series_id: str, mine: set[int]
) -> list[dict[str, Any]]:
    visible, visible_ids = visible_series_rows(
        conn, space=space, min_ep=mem["joined_epoch"], series_id=series_id, kind=DIAGRAM_KIND, mine=mine
    )
    return [
        {
            "diagram_id": r["artifact_id"],
            "series_id": r["series_id"],
            "version": int(r["version"]),
            "parent_diagram_id": r["parent_artifact_id"] if r["parent_artifact_id"] in visible_ids else None,
            "title": r["title"] or "",
            "saved_by": (r["meta"] or {}).get("saved_by") or r["uploaded_by"],
            "saved_by_name": (r["meta"] or {}).get("saved_by_name") or "",
            "save_note": str((r["meta"] or {}).get("save_note") or ""),
            "author_role": (r["meta"] or {}).get("author_role"),
            "node_count": int((r["meta"] or {}).get("node_count") or 0),
            "edge_count": int((r["meta"] or {}).get("edge_count") or 0),
            "element_count": int((r["meta"] or {}).get("element_count") or 0),
            "created_at": r["created_at"],
        }
        for r in visible
    ]


def _conflict_409_for_visible(latest: dict[str, Any]) -> HTTPException:
    return conflict_409(None, latest, id_field="diagram_id", lookup_principal=False)


def _conflict_409_opaque() -> HTTPException:
    """Non-leaking conflict when a newer restricted version exists that the caller cannot read (M3, C2)."""
    return HTTPException(
        409,
        {
            "code": "newer_version",
            "message": "This diagram was updated while you were editing.",
        },
    )


def _insert_diagram_version(
    conn,
    *,
    space: dict[str, Any],
    epoch: int,
    doc: dict[str, Any],
    label_ids: list[int],
    actor_id: str,
    actor_name: str,
    task_id: str | None = None,
    uploaded_by: str | None = None,
    author_role: str | None = None,
    parent: dict[str, Any] | None = None,
    save_note: str = "",
    template_id: str | None = None,
    post_message: bool = False,
    thread_root_id: str | None = None,
    sender_client_id: str | None = None,
    replace_scene: bool = False,
    series_locked: bool = False,
) -> dict[str, Any]:
    raw_json, size_bytes, sha = prepare_inline_json(doc, max_bytes=MAX_DIAGRAM_BYTES, label="diagram")

    artifact_id = new_id("art")
    series_id = artifact_id
    version = 1
    parent_id: str | None = None

    if parent is not None:
        series_id = str(parent["series_id"])
        parent_id = str(parent["artifact_id"])
        if not series_locked:
            # Share exact row-level lock with artifacts_api & scenarios_api (fixes H6).
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
        # Compute max(version) across ALL kinds in this series so artifact_series_version_uq can never collide (H6).
        top = conn.execute("select max(version) as mv from artifact where series_id = %s", (series_id,)).fetchone()
        version = int(top["mv"] or int(parent["version"])) + 1

    title = doc["title"]
    name = _filename(title)
    meta = _build_meta(
        doc,
        sha=sha,
        saved_by=actor_id,
        saved_by_name=actor_name,
        save_note=save_note,
        author_role=author_role,
        template_id=template_id,
    )
    row = insert_inline_artifact_row(
        conn,
        artifact_id=artifact_id,
        space_id=space["space_id"],
        epoch=epoch,
        task_id=task_id,
        uploaded_by=uploaded_by,
        series_id=series_id,
        version=version,
        parent_id=parent_id,
        kind=DIAGRAM_KIND,
        mime_type=DIAGRAM_MIME,
        title=title,
        name=name,
        size_bytes=size_bytes,
        sha=sha,
        raw_json=raw_json,
        label_ids=label_ids,
        meta=meta,
        actor_id=actor_id,
        chunks_text=dm.describe_plain_text(doc),
    )

    # Atomically advance shared PostgreSQL live state to the newly committed version (H3, C1, C2).
    els_json = json.dumps(doc.get("elements") or [], ensure_ascii=False, separators=(",", ":"))
    live_row = conn.execute(
        """
        insert into diagram_live_state (
            series_id, space_id, base_artifact_id, base_version,
            vis_epoch, vis_labels, seq, elements, dirty, dirty_by, updated_at
        ) values (%s, %s, %s, %s, %s, %s, 1, %s::jsonb, false, '', now())
        on conflict (series_id) do update set
            base_artifact_id = excluded.base_artifact_id,
            base_version = excluded.base_version,
            vis_epoch = excluded.vis_epoch,
            vis_labels = excluded.vis_labels,
            seq = diagram_live_state.seq + 1,
            elements = excluded.elements,
            dirty = false,
            dirty_by = '',
            updated_at = now()
        returning seq
        """,
        (
            series_id,
            space["space_id"],
            artifact_id,
            version,
            epoch,
            label_ids,
            els_json,
        ),
    ).fetchone()
    new_seq = int(live_row["seq"]) if live_row else 1

    if post_message:
        msg_id = new_id("msg")
        verb = "Updated diagram" if version > 1 else "Created diagram"
        text = f"{verb} “{title}” (v{version})" + (f" — {save_note.strip()}" if save_note.strip() else "")
        body = {
            "text": text,
            "attachments": [
                {
                    "artifact_id": artifact_id,
                    "name": name,
                    "title": title,
                    "kind": DIAGRAM_KIND,
                    "render_mode": DIAGRAM_KIND,
                    "version": version,
                    "series_id": series_id,
                    "meta": meta,
                }
            ],
        }
        conn.execute(
            """
            insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
            values (%s, %s, %s, %s, 'chat', %s::jsonb, %s, %s)
            """,
            (
                msg_id,
                space["space_id"],
                epoch,
                actor_id,
                json.dumps(body, separators=(",", ":")),
                label_ids,
                thread_root_id,
            ),
        )
        hub.publish_space_event(
            space["space_id"],
            "message",
            epoch=epoch,
            thread_root_id=thread_root_id,
            vis_epoch=epoch,
            vis_labels=label_ids,
            conn=conn,
        )

    hub.publish_space_event(
        space["space_id"],
        "diagram",
        epoch=epoch,
        task_id=task_id,
        thread_root_id=thread_root_id,
        vis_epoch=epoch,
        vis_labels=label_ids,
        conn=conn,
    )
    diagram_hub.publish_op(
        space_id=space["space_id"],
        series_id=series_id,
        op="version_saved",
        payload={
            "artifact_id": artifact_id,
            "version": version,
            "seq": new_seq,
            "title": title,
            "saved_by": actor_id,
            "saved_by_name": actor_name,
            "author_role": author_role,
            "save_note": save_note.strip()[:500],
            "sender_client_id": (sender_client_id or "")[:64],
            "replace": replace_scene,
            "elements": doc.get("elements") or [],
        },
        vis_epoch=epoch,
        vis_labels=label_ids,
        conn=conn,
    )
    return dict(row)


def _serialize_diagram(
    space: dict[str, Any],
    art: dict[str, Any],
    versions: list[dict[str, Any]],
    *,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    doc = json.loads(art["inline_content"])
    meta = art["meta"] if isinstance(art["meta"], dict) else {}
    sem = dm.summarize_semantic(doc)
    visible_ids = {v["diagram_id"] for v in versions}
    latest_id = versions[0]["diagram_id"] if versions else art["artifact_id"]
    raw_parent = art["parent_artifact_id"]
    safe_parent = raw_parent if raw_parent in visible_ids else None
    out: dict[str, Any] = {
        "diagram_id": art["artifact_id"],
        "artifact_id": art["artifact_id"],
        "series_id": art["series_id"],
        "version": int(art["version"]),
        "parent_diagram_id": safe_parent,
        "latest_diagram_id": latest_id,
        "space_id": space["space_id"],
        "space_name": space["name"],
        "archived": space.get("archived_at") is not None,
        "can_edit": space.get("archived_at") is None,
        "title": doc.get("title") or art["title"] or "",
        "description": doc.get("description") or str(meta.get("description") or ""),
        "document": doc,
        "summary": sem,
        "versions": versions,
        "saved_by": meta.get("saved_by") or art["uploaded_by"],
        "saved_by_name": meta.get("saved_by_name") or "",
        "save_note": str(meta.get("save_note") or ""),
        "template_id": meta.get("template_id"),
        "author_role": meta.get("author_role"),
        "task_id": art["task_id"],
        "created_at": art["created_at"],
    }
    if warnings:
        out["warnings"] = warnings
    return out


def _require_active_task(conn, task_id: str, tool_name: str):
    task, space, min_ep, permitted = active_task(conn, task_id)
    blocked = check_tool_policy_allowed(conn, task, space, tool_name)
    if blocked:
        raise HTTPException(403, blocked)
    return task, space, min_ep, permitted


def _resolve_agent_series(
    conn,
    diagram_id: str,
    space: dict[str, Any],
    task: dict[str, Any],
    min_ep: int,
    permitted: set[int],
) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
    """Resolve `diagram_id` (artifact_id or series_id) to `(series_id, true_latest_meta, visible_latest_meta)` (M6)."""
    row = conn.execute(
        """
        select series_id from artifact
        where space_id = %s and kind = %s and (artifact_id = %s or series_id = %s)
        limit 1
        """,
        (space["space_id"], DIAGRAM_KIND, diagram_id, diagram_id),
    ).fetchone()
    if not row:
        raise HTTPException(404, "diagram not found")
    series_id = str(row["series_id"])
    rows = conn.execute(
        f"""
        select {_META_COLS} from artifact
        where space_id = %s and series_id = %s and kind = %s
        order by version desc, created_at desc
        """,
        (space["space_id"], series_id, DIAGRAM_KIND),
    ).fetchall()
    if not rows:
        raise HTTPException(404, "diagram not found")
    true_latest = dict(rows[0])
    visible_latest = next(
        (dict(r) for r in rows if _can_task_read_row(space, task, min_ep, permitted, dict(r))),
        None,
    )
    if visible_latest is None:
        raise HTTPException(404, "diagram not found")
    return series_id, true_latest, visible_latest


# ------------------------------------------------------------------ Request models


class PointerIn(BaseModel):
    x: float
    y: float
    tool: Literal["pointer", "laser"] = "pointer"

    @field_validator("x", "y", mode="before")
    @classmethod
    def _validate_coord(cls, v: Any) -> float:
        if isinstance(v, bool) or v is None:
            raise ValueError("pointer coordinate must be a finite number")
        try:
            f = float(v)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("pointer coordinate must be a finite number") from exc
        if not math.isfinite(f) or abs(f) > MAX_POINTER_COORD:
            raise ValueError(f"pointer coordinate must be finite within [-{int(MAX_POINTER_COORD)}, {int(MAX_POINTER_COORD)}]")
        return round(f, 2)


class HumanDiagramCreateIn(BaseModel):
    created_by: str = Field(min_length=1, max_length=120)
    template_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    document: dict[str, Any] | None = None
    post_message: bool = True


class HumanDiagramVersionIn(BaseModel):
    saved_by: str = Field(min_length=1, max_length=120)
    document: dict[str, Any] | None = None
    elements: list[dict[str, Any]] | None = None
    app_state: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    note: str = Field(default="", max_length=500)
    post_message: bool = False
    base_version: int | None = Field(default=None, ge=1)
    overwrite_newer: bool = False
    restore_version: bool = False
    sender_client_id: str | None = Field(default=None, max_length=64)


class LiveDiagramOpIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    client_id: str = Field(min_length=1, max_length=64)
    op: Literal["join", "leave", "cursor", "elements"]
    elements: list[dict[str, Any]] | None = None
    pointer: PointerIn | None = None
    button: Literal["up", "down"] | None = None
    selectedElementIds: dict[str, bool] | None = None


class AgentDiagramCreateIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=1000)
    layout: str = Field(default="lr", max_length=16)
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)
    elements: list[dict[str, Any]] = Field(default_factory=list)
    note: str = Field(default="", max_length=500)


class AgentDiagramUpdateIn(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    add_nodes: list[dict[str, Any]] | None = None
    update_nodes: list[dict[str, Any]] | None = None
    remove_ids: list[str] | None = None
    add_edges: list[dict[str, Any]] | None = None
    update_edges: list[dict[str, Any]] | None = None
    elements: list[dict[str, Any]] | None = None
    merge_live: bool = True
    expected_version: int | None = Field(default=None, ge=1)
    note: str = Field(default="", max_length=500)


def room_for_new_diagram(
    conn, space_id: str, person: str, doc: dict[str, Any], *, label_ids: Iterable[int] = (), raw_input: Any = None,
    extra: tuple[str, ...] = (),
) -> tuple[dict, dict, set[int], list[int]]:  # fmt: skip
    """``(room, membership, labels they may read, the new diagram's labels)`` where ``person`` may make this one, or 4xx."""
    from .features import is_feature_enabled

    space, mem, mine = _require_viewer_space(conn, space_id, person)
    if not is_feature_enabled(conn, "diagrams", person, space_id=space_id):
        raise HTTPException(403, "Diagrams are disabled by feature flag policy.")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    _scan_diagram_dlp(conn, raw_input=raw_input, doc=doc, extra=extra)
    corpus = dm.dlp_scan_corpus(raw_input=raw_input, canonical_doc=doc, extra=extra)
    lids = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=corpus,
        existing_label_ids={*_division_upload_labels(conn, space), *label_ids},
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    return space, mem, mine, lids


def room_for_diagram_copy(conn, art: dict, space_id: str, person: str) -> tuple[dict, list[int], dict[str, Any]]:
    """``(room, labels, document)`` of a copy of one saved version, or 4xx when it can't be made there."""
    try:
        doc, _warnings = dm.normalize_document(
            json.loads(art["inline_content"]), fallback_title=art["title"] or "Untitled diagram", strip_deleted=True
        )
    except dm.DiagramProblems:  # which are, is for those who can open it to see
        raise HTTPException(422, "this diagram has problems, so it can't be copied until it is opened and corrected") from None
    space, _mem, _mine, lids = room_for_new_diagram(conn, space_id, person, doc, label_ids=art["label_ids"] or [])
    return space, lids, doc


def copy_diagram(conn, art: dict, space_id: str, person: str, *, saved_by_name: str) -> dict:
    """A copy of one saved version in another room, as the person's own new diagram, without its comments."""
    space, lids, doc = room_for_diagram_copy(conn, art, space_id, person)
    return _insert_diagram_version(
        conn, space=space, epoch=int(space["current_epoch"]), doc=doc, label_ids=lids, actor_id=person,
        actor_name=saved_by_name, uploaded_by=person,
    )  # fmt: skip


def build_diagrams_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------------ Templates

    @router.get("/v1/diagrams/templates")
    def get_templates(_=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        return dm.list_templates()

    # ------------------------------------------------------------------ Human REST routes

    @router.get("/v1/diagrams")
    def list_my_diagrams(viewer: str, q: str | None = None, limit: int = 100, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        """List the latest visible version of every diagram in all open rooms ``viewer`` is in."""
        dm.validate_diagram_payload(viewer, q)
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
        dm.validate_diagram_payload(viewer, q)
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

    @router.post("/v1/spaces/{space_id}/diagrams", status_code=201)
    def create_human_diagram(
        space_id: str, body: HumanDiagramCreateIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        dm.validate_diagram_payload(body.created_by, body.template_id, body.title, body.description, body.document)
        if body.template_id and body.document is not None:
            raise HTTPException(400, "provide either template_id or document, not both")

        if body.document is not None:
            raw_doc = deepcopy(body.document)
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            if body.description is not None:
                raw_doc["description"] = body.description.strip()
        else:
            tpl = dm.get_template(body.template_id or "blank")
            if not tpl:
                raise HTTPException(404, "unknown diagram template")
            raw_doc = deepcopy(tpl["document"])
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            if body.description is not None:
                raw_doc["description"] = body.description.strip()

        try:
            doc, warnings = dm.normalize_document(
                raw_doc, fallback_title=body.title or "Untitled diagram", strip_deleted=True
            )
        except dm.DiagramProblems as exc:
            raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

        with db.tx() as conn:
            space, mem, mine, lids = room_for_new_diagram(
                conn, space_id, body.created_by, doc, raw_input=body.document,
                extra=(body.title or "", body.description or ""),
            )  # fmt: skip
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

    @router.get("/v1/diagrams/{diagram_id}")
    def get_diagram(diagram_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        dm.validate_diagram_payload(diagram_id, viewer)
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_diagram(conn, diagram_id, viewer)
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return _serialize_diagram(space, art, versions)

    @router.post("/v1/diagrams/{diagram_id}/versions", status_code=201)
    def save_human_diagram_version(
        diagram_id: str, body: HumanDiagramVersionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        dm.validate_diagram_payload(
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

            # Lock the series row set first (consistent lock ordering with live-op & artifacts_api — H6, C2).
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            true_latest = _true_latest_meta(conn, space["space_id"], series_id) or parent
            can_see_true_latest = _can_viewer_read_row(space, min_ep, mine, true_latest)
            if not can_see_true_latest:
                # Never allow overwriting or laundering a restricted newer version, and never leak its details (C2, M3).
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
                # Explicit restore copies ONLY persisted parent content — ignores client elements/document (C2),
                # AND preserves series labels/epoch monotonically so live peers cannot launder higher-labelled content (N1).
                candidate = deepcopy(parent_doc)
                doc, warnings = dm.normalize_document(
                    candidate, fallback_title=parent["title"] or "Untitled diagram", strip_deleted=True
                )
                save_note = body.note.strip() or f"Restored from v{parent['version']}"
                _scan_diagram_dlp(conn, doc=doc, extra=(save_note,))
                lid_set: set[int] = (
                    set(parent["label_ids"] or [])
                    | set(true_latest["label_ids"] or [])
                    | set(div_lids)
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
                # Merge with locked dirty live state when saving on top of current head so peers' edits committed
                # during the save HTTP round-trip are preserved via LWW (including deletions via tombstones).
                if (
                    parent["artifact_id"] == true_latest["artifact_id"]
                    and live_row is not None
                    and bool(live_row["dirty"])
                    and int(live_row["base_version"]) == int(parent["version"])
                    and isinstance(live_row["elements"], list)
                    and isinstance(candidate.get("elements"), list)
                ):
                    merged_for_save, _ = dm.reconcile_elements(
                        live_row["elements"],
                        candidate["elements"],
                        clamp_version_jumps=False,
                    )
                    candidate["elements"] = merged_for_save
                try:
                    doc, warnings = dm.normalize_document(
                        candidate, fallback_title=parent["title"] or "Untitled diagram", strip_deleted=True
                    )
                except dm.DiagramProblems as exc:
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

                # Monotonic label & epoch derivation: union parent, true_latest (if overwriting), and live state (C2).
                lid_set: set[int] = set(parent["label_ids"] or []) | set(div_lids)
                target_epoch = version_epoch(space, int(parent["epoch"]))
                if parent["artifact_id"] != true_latest["artifact_id"]:
                    lid_set.update(true_latest["label_ids"] or [])
                    if space["kind"] == "private":
                        target_epoch = min(target_epoch, int(true_latest["epoch"]))
                if live_row is not None and (bool(live_row["dirty"]) or parent["artifact_id"] != true_latest["artifact_id"]):
                    lid_set.update(live_row["vis_labels"] or [])
                    if space["kind"] == "private":
                        target_epoch = min(target_epoch, int(live_row["vis_epoch"]))
                save_corpus = dm.dlp_scan_corpus(raw_input=raw_client, canonical_doc=doc, extra=(save_note,))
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

    # ------------------------------------------------------------------ Live multiplayer collaboration routes

    @router.post("/v1/diagrams/{diagram_id}/live-op")
    def diagram_live_op(diagram_id: str, body: LiveDiagramOpIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Apply a live multiplayer cursor/presence/element delta with full membership, epoch, and DLP checks."""
        dm.validate_diagram_payload(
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
                    # Viewing an older or restricted-superseded version: do not join or publish cursors into latest room.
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

            # body.op == "elements": serialize against shared Postgres `diagram_live_state` (C2, H1, H2, H3, M8).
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
            if len(raw_els) > dm.MAX_ELEMENTS:
                raise HTTPException(400, f"too many elements in live update (max {dm.MAX_ELEMENTS})")

            # Scan incoming raw elements BEFORE sanitization too so tombstones & unknown fields can't bypass DLP (H1).
            _scan_diagram_dlp(conn, raw_input=raw_els, context="diagram edit")
            san = [s for idx, e in enumerate(raw_els) if (s := dm.sanitize_raw_element(e, idx=idx)) is not None]
            merged, changed, sync_back = dm.reconcile_elements_with_sync(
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

            # Also scan merged room elements so secrets split across separate live ops are caught (H1).
            _scan_diagram_dlp(conn, elements=merged, context="diagram edit")

            live_corpus = dm.dlp_scan_corpus(raw_input=raw_els, elements=merged)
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

    @router.get("/v1/diagrams/{diagram_id}/live-stream")
    async def diagram_live_stream(diagram_id: str, viewer: str, _=EdgeOrCoreCaller):
        """Per-viewer SSE stream for live multiplayer Excalidraw collaboration with strict C1/M19/L11 enforcement."""
        from .access_watch import WAKE, backstop, watch

        dm.validate_diagram_payload(diagram_id, viewer)

        def _preflight() -> tuple[str, str, bool]:
            with db.tx(bind_trace=False) as conn:
                space, _mem, art, _mine = _require_viewer_diagram_meta(conn, diagram_id, viewer)
                return str(art["series_id"]), str(art["artifact_id"]), space["kind"] == "private"

        # Fast pre-flight auth check (uniform 404 — M2, narrow cols — H2) offloaded from the asyncio event loop.
        series_id, req_artifact_id, is_private = await asyncio.to_thread(_preflight)

        def _load_initial() -> tuple[bool, dict[str, Any], int, int, set[int], str]:
            with db.tx() as conn:
                sp, m, a, permitted = _require_viewer_diagram_meta(conn, req_artifact_id, viewer)
                floor = int(m["joined_epoch"])
                true_latest = _true_latest_meta(conn, sp["space_id"], series_id) or a
                live_state = _read_live_state_readonly(conn, true_latest)
                can_live = (
                    a["artifact_id"] == true_latest["artifact_id"]
                    and _can_viewer_read_row(sp, floor, permitted, true_latest)
                    and label_set_readable(live_state["vis_labels"], permitted)
                    and (sp["kind"] != "private" or int(live_state["vis_epoch"]) >= floor)
                )
                if not can_live:
                    # C1 / M10: serve ONLY persisted elements of the requested artifact with live disabled.
                    persisted_els = _load_inline_elements(conn, a["artifact_id"])
                    paused_reason = (
                        "superseded"
                        if a["artifact_id"] != true_latest["artifact_id"]
                        and not _can_viewer_read_row(sp, floor, permitted, true_latest)
                        else "historical"
                    )
                    snap = {
                        "type": "diagram_snapshot",
                        "series_id": series_id,
                        "artifact_id": a["artifact_id"],
                        "version": int(a["version"]),
                        "seq": 0,
                        "live": False,
                        "paused_reason": paused_reason,
                        "elements": persisted_els,
                        "dirty": False,
                        "dirty_by": "",
                        "collaborators": [],
                    }
                    return False, snap, 0, floor, permitted, a["artifact_id"]

                snap = {
                    "type": "diagram_snapshot",
                    "series_id": series_id,
                    "artifact_id": live_state["base_artifact_id"],
                    "version": int(live_state["base_version"]),
                    "seq": int(live_state["seq"]),
                    "live": True,
                    "elements": live_state["elements"],
                    "dirty": bool(live_state["dirty"]),
                    "dirty_by": str(live_state["dirty_by"] or ""),
                    "collaborators": diagram_hub.collaborators_for(series_id),
                }
                return True, snap, int(live_state["seq"]), floor, permitted, live_state["base_artifact_id"]

        def _check_access() -> tuple[str, int, set[int]]:
            """Return ('ok' | 'paused' | 'revoked', min_epoch, permitted_labels) using narrow queries (H2, C1, L11)."""
            with db.tx() as conn:
                try:
                    sp, m, _a, permitted = _require_viewer_diagram_meta(conn, req_artifact_id, viewer)
                except HTTPException:
                    return "revoked", 0, set()
                floor = int(m["joined_epoch"])
                true_latest = _true_latest_meta(conn, sp["space_id"], series_id)
                if true_latest is None:
                    return "revoked", 0, set()
                if not _can_viewer_read_row(sp, floor, permitted, true_latest):
                    return "paused", floor, permitted
                lr = conn.execute(
                    "select vis_epoch, vis_labels from diagram_live_state where series_id = %s",
                    (series_id,),
                ).fetchone()
                if lr is not None and (
                    not label_set_readable(lr["vis_labels"], permitted)
                    or (sp["kind"] == "private" and int(lr["vis_epoch"]) < floor)
                ):
                    return "paused", floor, permitted
                return "ok", floor, permitted

        def _event_visible(ev: dict[str, Any], floor: int, permitted: set[int]) -> bool:
            vis_ep = ev.get("_vis_epoch")
            if is_private and isinstance(vis_ep, int) and vis_ep < floor:
                return False
            vis_labels = ev.get("_vis_labels")
            return not (vis_labels and not label_set_readable(vis_labels, permitted))

        async def _gen():
            # Subscribe INSIDE the generator BEFORE querying the Postgres snapshot (fixes M19 leak & race!).
            q, unsub = diagram_hub.subscribe(series_id)
            unwake = watch.wake(viewer, q)
            try:
                checked_at = time.monotonic()
                can_live, initial_snap, snap_seq, cur_min_epoch, cur_mine, _base_art = await asyncio.to_thread(
                    _load_initial
                )
                yield f"data: {json.dumps(initial_snap, separators=(',', ':'))}\n\n"
                if not can_live:
                    return

                # N4 / H3: Keep `snap_seq` fixed as the snapshot floor; use `seen_seqs` for exact dedup so out-of-order
                # cross-pod events (`seq+2` arriving before `seq+1`) are NEVER dropped, and heal real gaps via Postgres resync.
                seen_seqs: set[int] = set()
                expected_next_seq = snap_seq + 1
                gap_since: float | None = None
                last_check = checked_at
                last_keepalive = time.monotonic()
                check_interval = 2.0
                anyway_after = backstop()
                keepalive_interval = 10.0

                async def _emit_resync() -> bool:
                    nonlocal snap_seq, cur_min_epoch, cur_mine, expected_next_seq, gap_since, last_keepalive, last_check
                    began = time.monotonic()
                    try:
                        live_ok, fresh_snap, fresh_seq, cur_min_epoch, cur_mine, _ = await asyncio.to_thread(
                            _load_initial
                        )
                    except HTTPException:
                        yield_msg = {"type": "revoked", "series_id": series_id}
                        nonlocal _pending_terminal
                        _pending_terminal = yield_msg
                        return False
                    last_check = began
                    snap_seq = fresh_seq
                    seen_seqs.clear()
                    expected_next_seq = fresh_seq + 1
                    gap_since = None
                    last_keepalive = time.monotonic()
                    nonlocal _pending_resync_snap
                    _pending_resync_snap = fresh_snap
                    return live_ok

                _pending_terminal: dict[str, Any] | None = None
                _pending_resync_snap: dict[str, Any] | None = None
                unsure = False  # an event was held back for a label that may be newer than the last check
                checked_unreadable: set[frozenset[int]] = set()

                while True:
                    now = time.monotonic()
                    if watch.due(viewer, last_check, alone_every=check_interval, backstop=anyway_after) or (
                        unsure and now - last_check >= check_interval
                    ):
                        began = time.monotonic()
                        state, cur_min_epoch, cur_mine = await asyncio.to_thread(_check_access)
                        last_check, unsure = began, False
                        checked_unreadable.clear()
                        if state == "revoked":
                            yield f"data: {json.dumps({'type': 'revoked', 'series_id': series_id})}\n\n"
                            return
                        if state == "paused":
                            yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                            return
                    if gap_since is not None and now - gap_since >= 1.5:
                        live_ok = await _emit_resync()
                        if _pending_terminal is not None:
                            yield f"data: {json.dumps(_pending_terminal, separators=(',', ':'))}\n\n"
                            return
                        if _pending_resync_snap is not None:
                            yield f"data: {json.dumps(_pending_resync_snap, separators=(',', ':'))}\n\n"
                            _pending_resync_snap = None
                        if not live_ok:
                            return
                    if now - last_keepalive >= keepalive_interval:
                        last_keepalive = now
                        yield ": keepalive\n\n"
                    wait_for_s = 1.5 if gap_since is not None else check_interval
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=wait_for_s)
                    except TimeoutError:
                        continue
                    if ev is WAKE:
                        continue

                    if ev.get("type") == "_resync_needed":
                        live_ok = await _emit_resync()
                        if _pending_terminal is not None:
                            yield f"data: {json.dumps(_pending_terminal, separators=(',', ':'))}\n\n"
                            return
                        if _pending_resync_snap is not None:
                            yield f"data: {json.dumps(_pending_resync_snap, separators=(',', ':'))}\n\n"
                            _pending_resync_snap = None
                        if not live_ok:
                            return
                        continue

                    if watch.due(viewer, last_check, alone_every=check_interval, backstop=anyway_after) or (
                        unsure and time.monotonic() - last_check >= check_interval
                    ):
                        began = time.monotonic()
                        state, cur_min_epoch, cur_mine = await asyncio.to_thread(_check_access)
                        last_check, unsure = began, False
                        checked_unreadable.clear()
                        if state == "revoked":
                            yield f"data: {json.dumps({'type': 'revoked', 'series_id': series_id})}\n\n"
                            return
                        if state == "paused":
                            yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                            return

                    ev_seq = ev.get("seq")
                    if isinstance(ev_seq, int) and ev_seq > 0:
                        if ev_seq < expected_next_seq or ev_seq in seen_seqs:
                            continue
                        seen_seqs.add(ev_seq)
                        while expected_next_seq in seen_seqs:
                            seen_seqs.discard(expected_next_seq)
                            expected_next_seq += 1
                        if len(seen_seqs) > 512:
                            live_ok = await _emit_resync()
                            if _pending_terminal is not None:
                                yield f"data: {json.dumps(_pending_terminal, separators=(',', ':'))}\n\n"
                                return
                            if _pending_resync_snap is not None:
                                yield f"data: {json.dumps(_pending_resync_snap, separators=(',', ':'))}\n\n"
                                _pending_resync_snap = None
                            if not live_ok:
                                return
                            continue
                        if ev_seq > expected_next_seq:
                            if gap_since is None:
                                gap_since = time.monotonic()
                        elif not seen_seqs:
                            gap_since = None

                    if not _event_visible(ev, cur_min_epoch, cur_mine):
                        # Re-check permissions at most once per unseen label set (or after check_interval)
                        # if a newly interned label may have made this event visible.
                        vis_labels = ev.get("_vis_labels")
                        vis_set = frozenset(int(x) for x in vis_labels) if vis_labels else None
                        if (
                            vis_set
                            and not label_set_readable(vis_set, cur_mine)
                            and (vis_set not in checked_unreadable or time.monotonic() - last_check >= check_interval)
                        ):
                            began = time.monotonic()
                            state, cur_min_epoch, cur_mine = await asyncio.to_thread(_check_access)
                            last_check, unsure = began, False
                            if state == "revoked":
                                yield f"data: {json.dumps({'type': 'revoked', 'series_id': series_id})}\n\n"
                                return
                            if state == "paused":
                                yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                                return
                            if label_set_readable(vis_set, cur_mine):
                                checked_unreadable.clear()
                            else:
                                if len(checked_unreadable) >= 64:
                                    checked_unreadable.clear()
                                checked_unreadable.add(vis_set)
                        if not _event_visible(ev, cur_min_epoch, cur_mine):
                            if ev.get("type") == "diagram_version":
                                # L11: A newer restricted version superseded this live room — pause live sync cleanly!
                                yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                                return
                            if vis_set:
                                unsure = True
                            continue
                    last_keepalive = time.monotonic()
                    yield f"data: {json.dumps(strip_internal(ev), separators=(',', ':'))}\n\n"
            finally:
                unwake()
                unsub()

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # ------------------------------------------------------------------ Agent tool routes

    @router.get("/v1/tasks/{task_id}/diagrams")
    def agent_list_diagrams(task_id: str, q: str | None = None, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Agent tool `diagrams.list`: list visible diagrams in the task's room and record read taint (M1)."""
        dm.validate_diagram_payload(task_id, q)
        needle = (q or "").strip().casefold()
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.list")
            rows = conn.execute(
                """
                select artifact_id, series_id, version, title, epoch, meta, label_ids, created_at
                from artifact
                where space_id = %s and kind = %s and epoch >= %s
                order by series_id, version desc, created_at desc
                """,
                (space["space_id"], DIAGRAM_KIND, min_ep if space["kind"] == "private" else 0),
            ).fetchall()
            latest: dict[str, dict[str, Any]] = {}
            for r in rows:
                if space["kind"] == "private" and r["epoch"] > task["epoch"]:
                    continue
                if not label_set_readable(r["label_ids"], permitted):
                    continue
                sid = r["series_id"]
                if sid not in latest:
                    latest[sid] = dict(r)
            matched_rows: list[dict[str, Any]] = []
            for r in latest.values():
                meta = r["meta"] if isinstance(r["meta"], dict) else {}
                title = r["title"] or ""
                desc = str(meta.get("description") or "")
                if needle and needle not in title.casefold() and needle not in desc.casefold():
                    continue
                matched_rows.append(r)
            matched_rows.sort(
                key=lambda x: x["created_at"].isoformat() if hasattr(x["created_at"], "isoformat") else str(x["created_at"]),
                reverse=True,
            )
            capped = matched_rows[:50]

            # Record IFC read taint for every returned diagram row (fixes M1).
            if capped:
                log_reads(
                    conn,
                    task,
                    "artifacts",
                    [
                        (
                            r["artifact_id"],
                            list(r["label_ids"] or []),
                            {"kind": DIAGRAM_KIND, "artifact_id": r["artifact_id"], "title": r["title"], "op": "list"},
                        )
                        for r in capped
                    ],
                )
            all_lids = sorted({lid for r in capped for lid in (r["label_ids"] or [])})

            items: list[dict[str, Any]] = []
            for r in capped:
                meta = r["meta"] if isinstance(r["meta"], dict) else {}
                items.append(
                    {
                        "diagram_id": r["artifact_id"],
                        "series_id": r["series_id"],
                        "version": int(r["version"]),
                        "title": r["title"] or "",
                        "description": str(meta.get("description") or ""),
                        "node_count": int(meta.get("node_count") or 0),
                        "edge_count": int(meta.get("edge_count") or 0),
                        "url": f"/diagrams/{r['artifact_id']}",
                        "created_at": (
                            r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else str(r["created_at"])
                        ),
                    }
                )
            return {"diagrams": items, "count": len(matched_rows), "label_ids": all_lids}

    @router.post("/v1/tasks/{task_id}/diagrams", status_code=201)
    def agent_create_diagram(
        task_id: str, body: AgentDiagramCreateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `diagrams.create`: compile semantic nodes/edges into Excalidraw v2 and store v1."""
        raw_body = body.model_dump()
        dm.validate_diagram_payload(task_id, raw_body)
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_active_task(conn, task_id, "diagrams.create")
            try:
                doc = dm.compile_semantic_spec(
                    title=body.title,
                    description=body.description,
                    nodes=body.nodes,
                    edges=body.edges,
                    raw_elements=body.elements,
                    layout=body.layout,
                )
            except dm.DiagramProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            _scan_diagram_dlp(conn, raw_input=raw_body, doc=doc, extra=(body.note,))
            base_lids = sorted(set(_task_taint_labels(conn, task, space)))
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=dm.dlp_scan_corpus(raw_input=raw_body, canonical_doc=doc, extra=(body.note,)),
                existing_label_ids=base_lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            # R3-6: Reload epoch permitted labels after classification (which may have newly interned a permitted label).
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "task labels exceed current room epoch")
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=lids, task=task
            )
            art = _insert_diagram_version(
                conn,
                space=space,
                epoch=eff_epoch,
                doc=doc,
                label_ids=lids,
                actor_id=task["requested_by"],
                actor_name=f"Agent ({task['agent_role']})",
                task_id=task_id,
                author_role=task["agent_role"],
                save_note=body.note,
                thread_root_id=root_id,
            )
            sem = dm.summarize_semantic(doc)
            return {
                "diagram_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "title": doc["title"],
                "url": f"/diagrams/{art['artifact_id']}",
                "summary": sem,
                "label_ids": lids,
            }

    @router.get("/v1/tasks/{task_id}/diagrams/{diagram_id}")
    def agent_read_diagram(
        task_id: str,
        diagram_id: str,
        include_raw: bool = False,
        _=AgentsOrCoreCaller,
    ) -> dict[str, Any]:
        """Agent tool `diagrams.read`: read latest readable version in series (plus shared PG live edits) & record taint."""
        dm.validate_diagram_payload(task_id, diagram_id)
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.read")
            series_id, true_latest, art = _resolve_agent_series(conn, diagram_id, space, task, min_ep, permitted)
            assert art is not None

            full_row = conn.execute(
                "select inline_content from artifact where artifact_id = %s",
                (art["artifact_id"],),
            ).fetchone()
            doc = json.loads(full_row["inline_content"])

            read_lids: set[int] = set(art["label_ids"] or [])
            has_live_edits = False
            if art["artifact_id"] == true_latest["artifact_id"]:
                live_state = _read_live_state_readonly(conn, true_latest)
                live_readable = (
                    live_state["dirty"]
                    and int(live_state["base_version"]) == int(art["version"])
                    and label_set_readable(live_state["vis_labels"], permitted)
                    and (
                        space["kind"] != "private"
                        or (min_ep <= int(live_state["vis_epoch"]) <= int(task["epoch"]))
                    )
                )
                if live_readable:
                    doc = {**doc, "elements": live_state["elements"]}
                    has_live_edits = True
                    read_lids.update(live_state["vis_labels"])

            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        art["artifact_id"],
                        sorted(read_lids),
                        {"kind": DIAGRAM_KIND, "artifact_id": art["artifact_id"], "title": art["title"]},
                    )
                ],
            )
            sem = dm.summarize_semantic(doc)
            raw_comments = load_comments(
                conn,
                space["space_id"],
                [series_id],
                min_epoch=min_ep if space["kind"] == "private" else 0,
                readers=[permitted],
                open_only=True,
                limit=25,
            )
            cmt_lids = sorted(comment_labels(raw_comments))
            if cmt_lids:
                log_reads(
                    conn,
                    task,
                    "artifacts",
                    [
                        (
                            f"{art['artifact_id']}:comments",
                            cmt_lids,
                            {"kind": "diagram_comments", "artifact_id": art["artifact_id"]},
                        )
                    ],
                )
            open_cmts = [comments_for_agent(c) for c in raw_comments]
            all_lids = sorted(read_lids | set(cmt_lids))
            out: dict[str, Any] = {
                "diagram_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": series_id,
                "version": int(art["version"]),
                "title": doc.get("title") or art["title"] or "",
                "description": doc.get("description") or "",
                "url": f"/diagrams/{art['artifact_id']}",
                "has_unsaved_live_edits": has_live_edits,
                "summary": sem,
                "open_comments": open_cmts,
                "label_ids": all_lids,
            }
            if include_raw:
                out["elements"] = doc.get("elements") or []
            return out

    @router.post("/v1/tasks/{task_id}/diagrams/{diagram_id}/update", status_code=201)
    def agent_update_diagram(
        task_id: str, diagram_id: str, body: AgentDiagramUpdateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `diagrams.update`: collaboratively update latest diagram version into v(N+1) (M6, H3, L11)."""
        raw_body = body.model_dump()
        dm.validate_diagram_payload(task_id, diagram_id, raw_body)

        has_mutation = any(
            x is not None
            for x in (
                body.title,
                body.description,
                body.elements,
            )
        ) or any(
            bool(x)
            for x in (
                body.add_nodes,
                body.update_nodes,
                body.remove_ids,
                body.add_edges,
                body.update_edges,
            )
        )
        if not has_mutation:
            raise HTTPException(
                422,
                {
                    "message": "diagrams.update requires at least one change",
                    "problems": [
                        "provide at least one of title, description, add_nodes, update_nodes, remove_ids, add_edges, update_edges, or elements"
                    ],
                },
            )

        # Phase 1: resolve to series latest, verify clearance, and commit parent read_log taint BEFORE validating edits.
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.update")
            series_id, true_latest, visible_latest = _resolve_agent_series(
                conn, diagram_id, space, task, min_ep, permitted
            )
            assert visible_latest is not None
            if true_latest["artifact_id"] != visible_latest["artifact_id"]:
                # True latest exceeds this task's clearance or epoch: refuse without leaking details (M6, C2).
                raise _conflict_409_opaque()
            if body.expected_version is not None and int(true_latest["version"]) != body.expected_version:
                raise HTTPException(
                    409,
                    {
                        "code": "version_conflict",
                        "message": (
                            f"Diagram is at version {true_latest['version']} (expected {body.expected_version}); "
                            "call diagrams.read and retry."
                        ),
                        "version": int(true_latest["version"]),
                        "diagram_id": true_latest["artifact_id"],
                    },
                )
            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        true_latest["artifact_id"],
                        list(true_latest["label_ids"] or []),
                        {"kind": DIAGRAM_KIND, "artifact_id": true_latest["artifact_id"], "title": true_latest["title"]},
                    )
                ],
            )

        # Phase 2: lock series + shared live_state atomically, apply patch, DLP scan, commit v(N+1).
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.update")
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            true_latest = _true_latest_meta(conn, space["space_id"], series_id)
            if not true_latest:
                raise HTTPException(404, "diagram not found")
            if not _can_task_read_row(space, task, min_ep, permitted, true_latest):
                raise _conflict_409_opaque()
            if body.expected_version is not None and int(true_latest["version"]) != body.expected_version:
                raise HTTPException(
                    409,
                    {
                        "code": "version_conflict",
                        "message": (
                            f"Diagram is at version {true_latest['version']} (expected {body.expected_version}); "
                            "call diagrams.read and retry."
                        ),
                        "version": int(true_latest["version"]),
                        "diagram_id": true_latest["artifact_id"],
                    },
                )

            full_row = conn.execute(
                "select inline_content from artifact where artifact_id = %s",
                (true_latest["artifact_id"],),
            ).fetchone()
            parent_doc = json.loads(full_row["inline_content"])

            extra_live_labels: list[int] = []
            live_vis_epoch: int | None = None
            if body.merge_live and body.elements is None:
                lr = conn.execute(
                    """
                    select base_artifact_id, base_version, vis_epoch, vis_labels, elements, dirty
                    from diagram_live_state
                    where series_id = %s
                    for update
                    """,
                    (series_id,),
                ).fetchone()
                if lr and bool(lr["dirty"]) and lr["base_artifact_id"] == true_latest["artifact_id"] and int(lr["base_version"]) == int(true_latest["version"]):
                    live_readable = label_set_readable(lr["vis_labels"], permitted) and (
                        space["kind"] != "private" or (min_ep <= int(lr["vis_epoch"]) <= int(task["epoch"]))
                    )
                    if not live_readable:
                        raise _conflict_409_opaque()
                    if isinstance(lr["elements"], list):
                        parent_doc = {**parent_doc, "elements": lr["elements"]}
                    extra_live_labels = list(lr["vis_labels"] or [])
                    live_vis_epoch = int(lr["vis_epoch"])
                    if extra_live_labels:
                        log_reads(
                            conn,
                            task,
                            "artifacts",
                            [
                                (
                                    f"{true_latest['artifact_id']}:live",
                                    extra_live_labels,
                                    {"kind": DIAGRAM_KIND, "artifact_id": true_latest["artifact_id"], "op": "merge_live"},
                                )
                            ],
                        )

            try:
                doc = dm.apply_patch(
                    parent_doc,
                    title=body.title,
                    description=body.description,
                    add_nodes=body.add_nodes,
                    update_nodes=body.update_nodes,
                    remove_ids=body.remove_ids,
                    add_edges=body.add_edges,
                    update_edges=body.update_edges,
                    replace_elements=body.elements,
                )
            except dm.DiagramProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

            _scan_diagram_dlp(conn, raw_input=raw_body, doc=doc, extra=(body.note,))
            base_lids = sorted(
                set(_task_taint_labels(conn, task, space))
                | set(true_latest["label_ids"] or [])
                | set(extra_live_labels)
            )
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=dm.dlp_scan_corpus(raw_input=raw_body, canonical_doc=doc, extra=(body.note,)),
                existing_label_ids=base_lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            # R3-6: Reload epoch permitted labels after classification (which may have newly interned a permitted label).
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "task labels exceed current room epoch")
            upd_epoch = (
                min(
                    int(task["epoch"]),
                    int(true_latest["epoch"]),
                    *([] if live_vis_epoch is None else [live_vis_epoch]),
                )
                if space["kind"] == "private"
                else int(task["epoch"])
            )
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=upd_epoch, label_ids=lids, task=task
            )

            art = _insert_diagram_version(
                conn,
                space=space,
                epoch=eff_epoch,
                doc=doc,
                label_ids=lids,
                actor_id=task["requested_by"],
                actor_name=f"Agent ({task['agent_role']})",
                task_id=task_id,
                author_role=task["agent_role"],
                parent=true_latest,
                save_note=body.note,
                thread_root_id=root_id,
                replace_scene=body.elements is not None,
                series_locked=True,
            )
            sem = dm.summarize_semantic(doc)
            return {
                "diagram_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "parent_diagram_id": true_latest["artifact_id"],
                "title": doc["title"],
                "url": f"/diagrams/{art['artifact_id']}",
                "summary": sem,
                "label_ids": lids,
            }

    return router
