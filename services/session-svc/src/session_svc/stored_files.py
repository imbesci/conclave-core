"""Register a file whose bytes the edge has already stored: an upload, an edited version, or one a feature generated.

Features that build a file (a grid's Excel export, a scenario saved to Excel, a Word file with tracked changes) have
the edge write the bytes and then call the feature's own core endpoint with a ``StoredFile``. That endpoint works out
the labels itself, from what went into the file, and calls ``save_artifact``. The edge never says what the labels are.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import BaseModel, Field

from .live import hub

MAX_CHUNKS_PER_FILE = 250
MAX_CHUNK_CHARS = 8_000
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


class StoredFile(BaseModel):
    """What the edge knows about a file it stored: where it is and the text it extracted from it."""

    uri: str = Field(min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(min_length=1, max_length=40)
    size_bytes: int = Field(ge=0, le=50 * 1024 * 1024)
    page_count: int | None = Field(default=None, ge=0, le=5000)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[dict[str, Any]] = Field(default_factory=list, max_length=MAX_CHUNKS_PER_FILE)


def clean_name(name: str, fallback: str = "file") -> str:
    return _SAFE_NAME_RE.sub("_", name).strip(" .")[:180] or fallback


def save_artifact(
    conn,
    file: StoredFile,
    *,
    space: dict,
    saved_by: str,
    label_ids: Iterable[int] = (),
    revises: dict | None = None,
    title: str | None = None,
    note: str = "",
    source: dict[str, Any] | None = None,
    message: str | None = None,
    inline_content: str | None = None,
) -> dict:
    """Add ``file`` to ``space`` at its current epoch, as version 1 or as the next version of the ``revises`` row.

    ``label_ids`` must cover everything that went into the file. The division's own labels, and those of the file it
    revises, are added here. ``saved_by`` must be able to read the result, or this raises 403. The caller has already
    checked membership (and access to ``revises``). ``source`` records which feature made it, e.g.
    ``{"feature": "grid", "ref": "grd_1"}``. ``inline_content`` is for text kept in the database instead of a stored file; the
    caller has already checked it. ``message`` posts the file to the room with that text; ``{version}`` in it becomes the version number.
    """
    from .artifacts_api import infer_mime_type, infer_render_mode
    from .uploads import _division_upload_labels

    space_id, epoch = space["space_id"], int(space["current_epoch"])
    lids = sorted({*label_ids, *_division_upload_labels(conn, space), *((revises or {}).get("label_ids") or [])})
    if not label_set_readable(lids, viewer_permitted(conn, saved_by)):
        raise HTTPException(403, "you can't save a file built from sources you can't read")

    name = clean_name(file.name, (revises or {}).get("name") or "file")
    kind = file.kind.strip().lower()
    render_mode = infer_render_mode(kind, name)
    mime = infer_mime_type(render_mode, name)
    artifact_id = new_id("art")
    uri = file.uri if inline_content is None else f"inline://{space_id}/e{epoch}/{artifact_id}"
    series_id, version = artifact_id, 1
    if revises:
        series_id = revises["series_id"]
        conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
        top = conn.execute("select max(version) as v from artifact where series_id = %s", (series_id,)).fetchone()
        version = int(top["v"] or 1) + 1
    title = title or (revises or {}).get("title") or name
    meta = {**file.meta, **({"save_note": note.strip()} if note.strip() else {}), **({"source": source} if source else {})}
    conn.execute("select set_config('conclave.actor', %s, true)", (saved_by,))
    conn.execute(
        """
        insert into artifact (
            artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes, uploaded_by, page_count,
            meta, series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, inline_content
        )
        values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            artifact_id, space_id, epoch, lids, uri, kind, name, file.size_bytes, saved_by, file.page_count,
            json.dumps(meta), series_id, version, revises["artifact_id"] if revises else None, title, mime,
            str(file.meta.get("raw_sha256") or ""), render_mode, inline_content,
        ),
    )
    for ord_, chunk in enumerate(file.chunks):
        text = str(chunk.get("text") or "").replace("\x00", "").strip()
        if text:
            conn.execute(
                """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
                   values (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    f"{artifact_id}#{ord_}", artifact_id, space_id, epoch, chunk.get("page"), ord_,
                    str(chunk.get("heading") or "").replace("\x00", "")[:240], text[:MAX_CHUNK_CHARS],
                ),
            )
    saved = {
        "artifact_id": artifact_id,
        "series_id": series_id,
        "version": version,
        "name": name,
        "title": title,
        "kind": kind,
        "render_mode": render_mode,
        "mime_type": mime,
        "size_bytes": file.size_bytes,
        "page_count": file.page_count,
    }
    message_id = None
    if message is not None:
        message = message.replace("{version}", str(version))
        message_id = new_id("msg")
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
               values (%s, %s, %s, %s, 'chat', %s, %s)""",
            (message_id, space_id, epoch, saved_by, json.dumps({"text": message, "attachments": [saved]}), lids),
        )
    hub.publish_space_event(space_id, "artifact", epoch=epoch, conn=conn)
    return {
        **saved,
        "space_id": space_id,
        "epoch": epoch,
        "label_ids": lids,
        "parent_artifact_id": revises["artifact_id"] if revises else None,
        "message_id": message_id,
    }
