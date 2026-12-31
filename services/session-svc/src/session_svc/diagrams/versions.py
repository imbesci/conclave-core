from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.diagrams.access import (
    _META_COLS,
    DIAGRAM_KIND,
    DIAGRAM_MIME,
    MAX_DIAGRAM_BYTES,
    _build_meta,
    _can_task_read_row,
    _filename,
)
from session_svc.diagrams.live_editing.hub import diagram_hub
from session_svc.diagrams.model import describing
from session_svc.documents.versioned_artifacts import (
    conflict_409,
    insert_inline_artifact_row,
    prepare_inline_json,
    visible_series_rows,
)
from session_svc.files.room_files import active_task
from session_svc.live.hub.live_hub import hub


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


def _update_live_drawing(
    conn,
    space: dict[str, Any],
    epoch: int,
    doc: dict[str, Any],
    label_ids: list[int],
    artifact_id,
    series_id,
    version,
):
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
    return new_seq


def _next_version_numbers(conn, parent: dict[str, Any] | None, series_locked: bool):
    artifact_id = new_id("art")
    series_id = artifact_id
    version = 1
    parent_id: str | None = None

    if parent is not None:
        series_id = str(parent["series_id"])
        parent_id = str(parent["artifact_id"])
        if not series_locked:
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
        top = conn.execute(
            "select max(version) as mv from artifact where series_id = %s", (series_id,)
        ).fetchone()
        version = int(top["mv"] or int(parent["version"])) + 1
    return artifact_id, series_id, version, parent_id


def _version_message_body(artifact_id, series_id, version, title, name, meta, text):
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
    return body


def _store_version_message(
    conn,
    space: dict[str, Any],
    epoch: int,
    label_ids: list[int],
    actor_id: str,
    thread_root_id: str | None,
    msg_id,
    body,
) -> None:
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


def _announce_diagram(
    conn, space: dict[str, Any], epoch: int, label_ids: list[int], thread_root_id: str | None
) -> None:
    hub.publish_space_event(
        space["space_id"],
        "message",
        epoch=epoch,
        thread_root_id=thread_root_id,
        vis_epoch=epoch,
        vis_labels=label_ids,
        conn=conn,
    )


def _announce_new_version(
    conn,
    space: dict[str, Any],
    epoch: int,
    label_ids: list[int],
    task_id: str | None,
    thread_root_id: str | None,
) -> None:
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

    artifact_id, series_id, version, parent_id = _next_version_numbers(conn, parent, series_locked)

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
        chunks_text=describing.describe_plain_text(doc),
    )

    new_seq = _update_live_drawing(conn, space, epoch, doc, label_ids, artifact_id, series_id, version)

    if post_message:
        msg_id = new_id("msg")
        verb = "Updated diagram" if version > 1 else "Created diagram"
        text = f"{verb} “{title}” (v{version})" + (f" — {save_note.strip()}" if save_note.strip() else "")
        body = _version_message_body(artifact_id, series_id, version, title, name, meta, text)
        _store_version_message(conn, space, epoch, label_ids, actor_id, thread_root_id, msg_id, body)
        _announce_diagram(conn, space, epoch, label_ids, thread_root_id)

    _announce_new_version(conn, space, epoch, label_ids, task_id, thread_root_id)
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
    sem = describing.summarize_semantic(doc)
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
