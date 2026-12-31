from __future__ import annotations

import hashlib
from datetime import datetime

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.documents.artifacts.content_validation import _has_visible_text, _sanitize_content
from session_svc.documents.artifacts.versions import newer_version, viewer_artifact
from session_svc.documents.diffs.hunks import _build_hunks, _text_lines
from session_svc.documents.reviews.applying import _pretty
from session_svc.documents.reviews.review_state import _mode
from session_svc.documents.reviews.schemas import OFFICE_MODES, TEXT_MODES, CompareIn, DirectEditIn
from session_svc.files.stored_files import StoredFile, save_artifact


def _edit_directly(space_id: str, artifact_id: str, body: DirectEditIn, db: Database) -> dict:
    with db.tx() as conn:
        space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, body.actor)
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "in_browser_editing", body.actor, space_id=space_id):
            raise HTTPException(403, "In-browser document editing is disabled by feature flag policy.")
        if space.get("archived_at") is not None:
            raise HTTPException(409, "this session is archived; unarchive it to edit")
        mode = _mode(art)
        if mode not in TEXT_MODES:
            raise HTTPException(400, "this type of document can't be edited here")
        if (art["inline_content"] is None) != (body.file is not None):
            raise HTTPException(400, "the stored file doesn't match this document")
        title = (body.title if body.title is not None else art.get("title") or art["name"]).strip()
        if not _has_visible_text(title):
            raise HTTPException(400, "artifact title cannot be empty")
        newer = newer_version(conn, space, mem, art, mine)
        if newer and not body.overwrite:
            raise newer
        content, sha = _sanitize_content(conn, mode, body.content, title, body.note)
        if content == art["inline_content"] and title == art["title"]:
            raise HTTPException(400, "Nothing has changed.")
        file = body.file or StoredFile(
            uri="inline://",
            name=art["name"],
            kind=art["kind"],
            size_bytes=len(content.encode("utf-8")),
            meta={"raw_sha256": sha, "interactive": True},
        )
        note = body.note.strip()
        return save_artifact(
            conn,
            file,
            space=space,
            saved_by=body.actor,
            revises=art,
            title=title[:160],
            note=note,
            source={"feature": "edit"},
            message=f"Edited {title} (version {{version}})" + (f": {note}" if note else ""),
            inline_content=content if body.file is None else None,
        )


def _compare_draft(space_id: str, artifact_id: str, body: CompareIn, db: Database) -> dict:
    with db.tx() as conn:
        _s, _m, art, _mine = viewer_artifact(conn, space_id, artifact_id, body.viewer)
        saved = art["inline_content"]
        if saved is None:
            rows = conn.execute(
                "select text from space_file_chunk where artifact_id = %s order by ord", (artifact_id,)
            ).fetchall()
            saved = "\n".join(r["text"] for r in rows)
    draft = body.content
    if _mode(art) == "chart":
        saved, draft = _pretty(saved), _pretty(draft)
    left, cut_left = _text_lines(saved)
    right, cut_right = _text_lines(draft)
    hunks, stats, cut = _build_hunks(left, right)
    name = art.get("title") or art["name"]
    return {
        "kind": "files",
        "space_id": space_id,
        "left": {
            "artifact_id": artifact_id,
            "name": f"{name}, version {art['version']}",
            "created_at": art["created_at"],
        },
        "right": {
            "artifact_id": None,
            "name": "Your unsaved version",
            "created_at": datetime.now(tz=art["created_at"].tzinfo),
        },
        "identical": saved == draft,
        "truncated": cut_left or cut_right or cut,
        "hunks_truncated": cut,
        "no_text": False,
        "stats": stats,
        "hunks": hunks,
        "metric_diff": {"numeric_deltas": [], "added_items": [], "removed_items": []},
        "draft_sha256": "sha256:" + hashlib.sha256(draft.encode("utf-8")).hexdigest(),
    }


def _source_documents(space_id: str, artifact_id: str, viewer: str, db: Database) -> list[dict]:
    with db.tx() as conn:
        space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, viewer)
        since = mem["joined_epoch"] if space["kind"] == "private" else 0
        stem = art["name"].rsplit(".", 1)[0].strip().lower()
        rows = conn.execute(
            """select * from artifact where space_id = %s and epoch >= %s and series_id <> %s
                     and (lower(regexp_replace(name, '\\.[^.]*$', '')) = %s or artifact_id = %s)
                   order by created_at desc limit 200""",
            (space_id, since, art["series_id"], stem, art["parent_artifact_id"]),
        ).fetchall()
    found: dict[str, dict] = {}
    for r in rows:
        mode = _mode(r)
        if mode not in (TEXT_MODES | OFFICE_MODES) or not label_set_readable(r["label_ids"], mine):
            continue
        if r["series_id"] not in found or found[r["series_id"]]["version"] < r["version"]:
            found[r["series_id"]] = {
                "artifact_id": r["artifact_id"],
                "series_id": r["series_id"],
                "version": r["version"],
                "name": r["name"],
                "title": r["title"] or r["name"],
                "render_mode": mode,
            }
    return list(found.values())[:5]


def add_direct_edits_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/edits", status_code=201)
    def edit_directly(space_id: str, artifact_id: str, body: DirectEditIn, _=EdgeOrCoreCaller) -> dict:
        """Save a person's own edit of a Markdown, HTML, chart or text document as its next version.

        ``file`` is set when the document is a stored file; its bytes are ``content``. Refused with ``newer_version`` when
        somebody saved one first, unless the person has seen that and chosen to ``overwrite``.
        """
        return _edit_directly(space_id, artifact_id, body, db)

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/compare")
    def compare_draft(space_id: str, artifact_id: str, body: CompareIn, _=EdgeOrCoreCaller) -> dict:
        """The difference between a saved version (left) and text somebody hasn't saved yet (right)."""
        return _compare_draft(space_id, artifact_id, body, db)

    @router.get("/v1/spaces/{space_id}/artifacts/{artifact_id}/source-documents")
    def source_documents(space_id: str, artifact_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """Documents in the room that a PDF was probably made from: same name, a type whose text can be changed."""
        return _source_documents(space_id, artifact_id, viewer, db)
