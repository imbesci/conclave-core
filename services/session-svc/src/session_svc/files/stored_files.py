"""Register a file whose bytes the edge has already stored: an upload, an edited version, or one a feature generated.

Features that build a file (a grid's Excel export, a scenario saved to Excel, a Word file with tracked changes) have
the edge write the bytes and then call the feature's own core endpoint with a ``StoredFile``. That endpoint works out
the labels itself, from what went into the file, and calls ``save_artifact``. The edge never says what the labels are.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import BaseModel, Field

from session_svc.files.text.storage import (
    MAX_FILE_BYTES,
    MAX_INLINE_SECTIONS,
    MAX_PAGES,
    MAX_SECTION_CHARS,
    store_text,
)
from session_svc.live.hub.live_hub import hub

MAX_CHUNK_CHARS = MAX_SECTION_CHARS
MAX_NAME_CHARS, MAX_NAME_BYTES = 160, 200


class StoredFile(BaseModel):
    """What the edge knows about a file it stored: where it is and the text it extracted from it.

    With ``text_pending`` the text is read in the background instead (see ``files.text``).
    """

    uri: str = Field(min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(min_length=1, max_length=40)
    size_bytes: int = Field(ge=0, le=MAX_FILE_BYTES)
    page_count: int | None = Field(default=None, ge=0, le=MAX_PAGES)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[dict[str, Any]] = Field(default_factory=list, max_length=MAX_INLINE_SECTIONS)
    text_pending: bool = False
    notice: str = Field(default="", max_length=600)


def clean_name(name: str, fallback: str = "file") -> str:
    """``name`` as a file name: letters and digits of any script, spaces and ``._-()&,'+``. Never a path, a control
    character or a leading dot. A name that is too long keeps its extension."""
    text = "".join(
        c if c.isalnum() or c in " ._-()&,'+" or unicodedata.category(c) in ("Mn", "Mc") else "\0"
        for c in unicodedata.normalize("NFC", name or "")
    )
    text = re.sub("\0+", "_", text).strip(" .")
    stem, dot, ext = text.rpartition(".")
    tail = f".{ext}" if dot and len(ext) <= 10 else ""
    body = (stem if tail else text)[: MAX_NAME_CHARS - len(tail)]
    while len(f"{body}{tail}".encode()) > MAX_NAME_BYTES:
        body = body[:-1]
    return (body.rstrip(" .") or fallback) + tail


def version_epoch(space: dict, base_epoch: int | None) -> int:
    """Epoch for a new version based on an existing item.

    In a private room, revising an item created before newer members joined keeps the base version's epoch
    (never above ``current_epoch``), so late joiners still see nothing while existing readers see the new version.
    """
    cur = int(space["current_epoch"])
    if space["kind"] == "private" and base_epoch is not None:
        return min(cur, int(base_epoch))
    return cur


def room_save_reason(
    conn,
    space: dict,
    *source_epochs: int,
    item: str = "this was created",
    viewer: str | None = None,
    label_ids: Iterable[int] = (),
) -> str:
    """One plain sentence explaining why an export can't be saved in ``space``, or ``""`` when saving is allowed."""
    from session_svc.files.uploads.known_files import _division_upload_labels
    from session_svc.files.uploads.room_files import _room_file_min_epoch

    if space.get("archived_at") is not None:
        return "This room is archived, so the Excel file can't be saved in the room."
    if source_epochs and min(int(e) for e in source_epochs) < _room_file_min_epoch(conn, space):
        return f"Someone joined this room after {item}, so the Excel file can't be saved in the room."
    if viewer is not None:
        lids = sorted({*label_ids, *_division_upload_labels(conn, space)})
        if not label_set_readable(lids, viewer_permitted(conn, viewer)):
            return "Your current access doesn't allow saving a copy in this room."
    return ""


def can_save_to_room(
    conn,
    space: dict,
    *source_epochs: int,
    viewer: str | None = None,
    label_ids: Iterable[int] = (),
) -> bool:
    """Whether material from ``source_epochs`` may be saved into ``space`` at its current epoch.

    Saving into a private room at its current epoch makes the result readable by everyone in the room now, so anything
    built from an earlier epoch (before the newest current member joined) must not be saved back into the room.
    """
    return not room_save_reason(conn, space, *source_epochs, viewer=viewer, label_ids=label_ids)


def require_room_save(conn, space: dict, *source_epochs: int, detail: str = "") -> None:
    """Raise 409 if saving material from ``source_epochs`` into ``space`` would expose pre-join private content."""
    from session_svc.files.uploads.room_files import _room_file_min_epoch

    if space.get("archived_at") is not None:
        raise HTTPException(409, "This room is archived, so the Excel file can't be saved in the room.")
    if source_epochs and min(int(e) for e in source_epochs) < _room_file_min_epoch(conn, space):
        raise HTTPException(
            409,
            detail or "Someone joined this room after this was created, so it can't be saved into the room.",
        )


def _labels_seen_before(conn, saved_by: str, space_id, sha, text_hash):
    prior_hash_labels: set[int] = set()
    actor_perm = viewer_permitted(conn, saved_by)
    if sha:
        prior_rows = conn.execute(
            """select space_id, label_ids, meta from artifact
               where content_sha256 = %s and content_sha256 <> ''""",
            (sha,),
        ).fetchall()
        for pr in prior_rows:
            prior_hash_labels |= {int(x) for x in (pr["label_ids"] or [])}
            pm = pr["meta"] if isinstance(pr["meta"], dict) else {}
            if pm.get("no_reshare") or pm.get("released"):
                msg = (
                    "Compliance-released items cannot be re-uploaded into this room."
                    if (pr["space_id"] == space_id or label_set_readable(pr["label_ids"] or [], actor_perm))
                    else "This content is restricted and cannot be shared in this room."
                )
                raise HTTPException(403, msg)
    if text_hash:
        prior_txt_rows = conn.execute(
            """select space_id, label_ids, meta from artifact
               where text_sha256 = %s""",
            (text_hash,),
        ).fetchall()
        for pr in prior_txt_rows:
            prior_hash_labels |= {int(x) for x in (pr["label_ids"] or [])}
            pm = pr["meta"] if isinstance(pr["meta"], dict) else {}
            if pm.get("no_reshare") or pm.get("released"):
                msg = (
                    "Compliance-released items cannot be re-uploaded into this room."
                    if (pr["space_id"] == space_id or label_set_readable(pr["label_ids"] or [], actor_perm))
                    else "This content is restricted and cannot be shared in this room."
                )
                raise HTTPException(403, msg)
    return prior_hash_labels, actor_perm


def _store_file_text(conn, file: StoredFile, saved_by: str, space_id, epoch, lids, kind, artifact_id) -> None:
    store_text(
        conn,
        {
            "artifact_id": artifact_id,
            "space_id": space_id,
            "epoch": epoch,
            "label_ids": lids,
            "kind": kind,
            "uploaded_by": saved_by,
        },
        file.chunks,
        pending=file.text_pending,
        notice=file.notice,
    )


def _announce_saved_file(
    conn, saved_by: str, revises: dict | None, message: str | None, space_id, epoch, lids, version, saved
) -> dict:
    message_id = None
    if message is not None:
        message = message.replace("{version}", str(version))
        message_id = new_id("msg")
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
               values (%s, %s, %s, %s, 'chat', %s, %s)""",
            (
                message_id,
                space_id,
                epoch,
                saved_by,
                json.dumps({"text": message, "attachments": [saved]}),
                lids,
            ),
        )
        hub.publish_space_event(space_id, "message", epoch=epoch, vis_epoch=epoch, vis_labels=lids, conn=conn)
    hub.publish_space_event(space_id, "artifact", epoch=epoch, vis_epoch=epoch, vis_labels=lids, conn=conn)
    return {
        **saved,
        "space_id": space_id,
        "epoch": epoch,
        "label_ids": lids,
        "parent_artifact_id": revises["artifact_id"] if revises else None,
        "message_id": message_id,
    }


def _store_new_version(
    conn,
    file: StoredFile,
    saved_by: str,
    revises: dict | None,
    title: str | None,
    note: str,
    source: dict[str, Any] | None,
    message: str | None,
    inline_content: str | None,
    space_id,
    epoch,
    name,
    sha,
    text_hash,
    lids,
) -> dict:
    from session_svc.documents.artifacts.render_modes import infer_mime_type, infer_render_mode

    kind = file.kind.strip().lower()
    render_mode = infer_render_mode(kind, name)
    mime = infer_mime_type(render_mode, name)
    artifact_id = new_id("art")
    uri = file.uri if inline_content is None else f"inline://{space_id}/e{epoch}/{artifact_id}"
    series_id, version = artifact_id, 1
    if revises:
        series_id = revises["series_id"]
        conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
        top = conn.execute(
            "select max(version) as v from artifact where series_id = %s", (series_id,)
        ).fetchone()
        version = int(top["v"] or 1) + 1
    meta = {
        **file.meta,
        **({"save_note": note.strip()} if note.strip() else {}),
        **({"source": source} if source else {}),
    }
    incomplete_read = bool(
        file.meta.get("no_text") or file.meta.get("truncated") or file.meta.get("unreadable_pages")
    )
    classification_state = "pending" if file.text_pending else ("failed" if incomplete_read else "ready")
    conn.execute("select set_config('conclave.actor', %s, true)", (saved_by,))
    conn.execute(
        """
        insert into artifact (
            artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes, uploaded_by, page_count,
            meta, series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, inline_content,
            classification_state, text_sha256
        )
        values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            artifact_id,
            space_id,
            epoch,
            lids,
            uri,
            kind,
            name,
            file.size_bytes,
            saved_by,
            file.page_count,
            json.dumps(meta),
            series_id,
            version,
            revises["artifact_id"] if revises else None,
            title,
            mime,
            sha,
            render_mode,
            inline_content,
            classification_state,
            text_hash,
        ),
    )
    _store_file_text(conn, file, saved_by, space_id, epoch, lids, kind, artifact_id)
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
    return _announce_saved_file(conn, saved_by, revises, message, space_id, epoch, lids, version, saved)


def _words_in_meta(file: StoredFile, key: str) -> list[str]:
    found = file.meta.get(key)
    return [str(x) for x in found if isinstance(x, str)] if isinstance(found, list) else []


def _refuse_restricted_copy(conn, space_id: str, epoch: int, hidden_labels: set[int]) -> None:
    from session_svc.spaces.epochs import epoch_info

    if not hidden_labels:
        return
    ep_info = epoch_info(conn, space_id, epoch)
    ep_perm = set(ep_info["permitted_label_ids"]) if ep_info else set()
    if not label_set_readable(sorted(hidden_labels), ep_perm):
        raise HTTPException(403, "This content is restricted and cannot be shared in this room.")


def save_artifact(
    conn,
    file: StoredFile,
    *,
    space: dict,
    saved_by: str,
    label_ids: Iterable[int] = (),
    revises: dict | None = None,
    source_epoch: int | None = None,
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

    from session_svc.files.uploads.known_files import _division_upload_labels
    from session_svc.governance.content_guard.checking import classify_and_check_room_content
    from session_svc.governance.content_guard.normalizing import chunk_texts_for_hash, normalized_text_sha256

    if space.get("archived_at") is not None:
        raise HTTPException(409, "This session is archived.")
    if source_epoch is not None:
        require_room_save(conn, space, source_epoch)

    space_id = space["space_id"]
    epoch = (
        version_epoch(space, int(revises["epoch"])) if revises is not None else int(space["current_epoch"])
    )
    name = clean_name(file.name, (revises or {}).get("name") or "file")
    title = title or (revises or {}).get("title") or name
    sha = str(file.meta.get("raw_sha256") or "")
    chunk_texts = chunk_texts_for_hash(file.chunks or [])
    scan_texts = [
        name,
        title,
        note or "",
        message or "",
        inline_content or "",
        *_words_in_meta(file, "sheets"),
        *chunk_texts,
    ]
    text_hash = normalized_text_sha256([inline_content or "", *chunk_texts])

    prior_hash_labels, actor_perm = _labels_seen_before(conn, saved_by, space_id, sha, text_hash)

    base_existing = sorted(
        {*label_ids, *_division_upload_labels(conn, space), *((revises or {}).get("label_ids") or [])}
    )
    _refuse_restricted_copy(conn, space_id, epoch, prior_hash_labels - set(base_existing))

    lids = classify_and_check_room_content(
        conn,
        space=space,
        actor=saved_by,
        texts=scan_texts,
        sensitivity_labels=_words_in_meta(file, "sensitivity_labels"),
        existing_label_ids=sorted(set(base_existing) | prior_hash_labels),
        epoch=epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=True,
    )
    if not label_set_readable(lids, actor_perm):
        raise HTTPException(403, "you can't save a file built from sources you can't read")

    return _store_new_version(
        conn,
        file,
        saved_by,
        revises,
        title,
        note,
        source,
        message,
        inline_content,
        space_id,
        epoch,
        name,
        sha,
        text_hash,
        lids,
    )
