"""Shared versioned inline artifact helpers used by scenarios_api and diagrams_api.

Handles filename sanitization, plain-text search chunk indexing, common version metadata, visible-series queries,
optimistic version conflict responses, and atomic inline artifact insertion + chat card / live event publishing.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from .live import hub
from .stored_files import MAX_CHUNK_CHARS, clean_name


def safe_artifact_filename(title: str, default_stem: str, extension: str) -> str:
    stem = clean_name(title, default_stem)
    if stem.lower().endswith(extension.lower()):
        return stem
    return f"{stem[:150]}{extension}"


def write_text_chunks(conn, artifact_id: str, space_id: str, epoch: int, description: str) -> None:
    sections = [s.strip() for s in description.split("\n\n") if s.strip()]
    for ord_, sec in enumerate(sections[:60]):
        lines = sec.splitlines()
        heading = lines[0][:180] if len(lines) > 1 and not lines[0].startswith("- ") else ""
        conn.execute(
            """
            insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
            values (%s, %s, %s, %s, null, %s, %s, %s)
            """,
            (f"{artifact_id}#{ord_}", artifact_id, space_id, epoch, ord_, heading, sec[:MAX_CHUNK_CHARS]),
        )


def build_version_meta(
    *,
    sha: str,
    description: str,
    saved_by: str,
    saved_by_name: str,
    save_note: str = "",
    author_role: str | None = None,
    template_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "raw_sha256": sha,
        "interactive": True,
        "description": description,
        "saved_by": saved_by,
        "saved_by_name": saved_by_name,
    }
    if extra:
        meta.update(extra)
    if save_note.strip():
        meta["save_note"] = save_note.strip()[:500]
    if author_role:
        meta["author_role"] = author_role
    if template_id:
        meta["template_id"] = template_id
    return meta


def visible_series_rows(
    conn,
    *,
    space: dict[str, Any],
    min_ep: int,
    series_id: str,
    kind: str,
    mine: set[int],
) -> tuple[list[dict[str, Any]], set[str]]:
    eff_min = min_ep if space["kind"] == "private" else 0
    rows = conn.execute(
        """
        select artifact_id, series_id, version, parent_artifact_id, title, epoch, task_id, uploaded_by,
               meta, label_ids, created_at
        from artifact
        where space_id = %s and series_id = %s and kind = %s and epoch >= %s
        order by version desc, created_at desc
        """,
        (space["space_id"], series_id, kind, eff_min),
    ).fetchall()
    visible = [r for r in rows if label_set_readable(r["label_ids"], mine)]
    return visible, {r["artifact_id"] for r in visible}


def conflict_409(
    conn,
    latest: dict[str, Any],
    *,
    id_field: str,
    lookup_principal: bool = False,
) -> HTTPException:
    meta = latest["meta"] if isinstance(latest["meta"], dict) else {}
    saved_by_name = str(meta.get("saved_by_name") or "").strip()
    if not saved_by_name:
        who_id = meta.get("saved_by") or latest["uploaded_by"]
        if lookup_principal and who_id:
            p_row = conn.execute("select display_name from principal where principal_id = %s", (who_id,)).fetchone()
            saved_by_name = (p_row["display_name"] if p_row else None) or str(who_id)
        else:
            saved_by_name = str(who_id or meta.get("author_role") or "Someone")
    latest_ver = int(latest["version"])
    created = latest["created_at"]
    saved_at = created.isoformat() if hasattr(created, "isoformat") else str(created or "")
    return HTTPException(
        409,
        {
            "code": "newer_version",
            "message": f"{saved_by_name} saved version {latest_ver} while you were editing.",
            "version": latest_ver,
            "saved_by": saved_by_name,
            "saved_at": saved_at,
            id_field: latest["artifact_id"],
        },
    )


def prepare_inline_json(doc: dict[str, Any], *, max_bytes: int, label: str) -> tuple[str, int, str]:
    raw_json = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    raw_bytes = raw_json.encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise HTTPException(400, f"{label} exceeds {max_bytes // 1000} KB size limit")
    return raw_json, len(raw_bytes), hashlib.sha256(raw_bytes).hexdigest()


def insert_inline_artifact_row(
    conn,
    *,
    artifact_id: str,
    space_id: str,
    epoch: int,
    task_id: str | None,
    uploaded_by: str | None,
    series_id: str,
    version: int,
    parent_id: str | None,
    kind: str,
    mime_type: str,
    title: str,
    name: str,
    size_bytes: int,
    sha: str,
    raw_json: str,
    label_ids: list[int],
    meta: dict[str, Any],
    actor_id: str,
    chunks_text: str,
) -> dict[str, Any]:
    uri = f"inline://{space_id}/e{epoch}/{artifact_id}"
    conn.execute("select set_config('conclave.actor', %s, true)", (actor_id,))
    row = conn.execute(
        """
        insert into artifact (
            artifact_id, space_id, epoch, task_id, uploaded_by, series_id, version, parent_artifact_id,
            kind, render_mode, title, name, mime_type, size_bytes, content_sha256, inline_content,
            uri, label_ids, meta
        ) values (
            %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s::jsonb
        )
        returning *
        """,
        (
            artifact_id,
            space_id,
            epoch,
            task_id,
            uploaded_by,
            series_id,
            version,
            parent_id,
            kind,
            kind,
            title,
            name,
            mime_type,
            size_bytes,
            sha,
            raw_json,
            uri,
            label_ids,
            json.dumps(meta, separators=(",", ":")),
        ),
    ).fetchone()
    write_text_chunks(conn, artifact_id, space_id, epoch, chunks_text)
    return dict(row)


def post_artifact_card_message(
    conn,
    *,
    space_id: str,
    epoch: int,
    actor_id: str,
    text: str,
    card_ref: dict[str, Any],
    label_ids: list[int],
    thread_root_id: str | None,
) -> str:
    msg_id = new_id("msg")
    body = {"text": text, "attachments": [card_ref]}
    conn.execute(
        """
        insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
        values (%s, %s, %s, %s, 'chat', %s::jsonb, %s, %s)
        """,
        (msg_id, space_id, epoch, actor_id, json.dumps(body), label_ids, thread_root_id),
    )
    hub.publish_space_event(
        space_id,
        "message",
        epoch=epoch,
        thread_root_id=thread_root_id,
        vis_epoch=epoch,
        vis_labels=label_ids,
        conn=conn,
    )
    return msg_id
