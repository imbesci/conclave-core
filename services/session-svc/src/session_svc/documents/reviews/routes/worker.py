from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.documents.artifacts.content_validation import _reject_nul, _sanitize_content
from session_svc.documents.artifacts.render_modes import MAX_INLINE_ARTIFACT_BYTES
from session_svc.documents.comments_router import load_comments
from session_svc.documents.reviews.applying import _apply_text, _edits, _finish, _ready_to_save, _screen
from session_svc.documents.reviews.review_state import _fail, _mode
from session_svc.documents.reviews.schemas import (
    LEASE_SECONDS,
    MAX_ATTEMPTS,
    TEXT_MODES,
    AppliedIn,
    ReviewClaimIn,
    TextIn,
)
from session_svc.files.uploads.room_files import _room_file_min_epoch


def add_worker_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/reviews/claim")
    def claim_reviews(body: ReviewClaimIn, _=EdgeOrCoreCaller) -> list[dict]:
        """Hand edits to the edge to write into files. A claim that isn't finished in time is handed out again."""
        out = []
        with db.tx() as conn:
            rows = conn.execute(
                """select * from artifact_review
                   where status = 'ready' or (status = 'applying' and lease_until < now())
                   order by updated_at limit %s for update skip locked""",
                (body.limit,),
            ).fetchall()
            for r in rows:
                if r["attempts"] >= MAX_ATTEMPTS:
                    _fail(conn, r, "The changes couldn't be written into the file.")
                    continue
                try:
                    _space, _mem, art, latest, mine = _ready_to_save(conn, r)
                except HTTPException as exc:
                    _fail(conn, r, str(exc.detail))
                    continue
                if latest["artifact_id"] != art["artifact_id"]:
                    _finish(conn, r, [])
                    continue
                edits, refused = _screen(conn, _edits(r))
                row = conn.execute(
                    """update artifact_review set status = 'applying', attempts = attempts + 1, updated_at = now(),
                              lease_until = now() + make_interval(secs => %s) where review_id = %s returning *""",
                    (LEASE_SECONDS, r["review_id"]),
                ).fetchone()
                series = conn.execute(
                    "select distinct series_id from artifact_comment where comment_id = any(%s)",
                    (r["comment_ids"],),
                ).fetchall()
                since = _room_file_min_epoch(conn, _space)
                comments = [
                    {
                        "comment_id": c["comment_id"],
                        "author_name": c["author_name"],
                        "body": c["body"],
                        "created_at": c["created_at"],
                        "replies": [
                            {
                                "author_name": x["author_name"],
                                "body": x["body"],
                                "created_at": x["created_at"],
                            }
                            for x in c["replies"]
                        ],
                    }
                    for c in load_comments(
                        conn,
                        r["space_id"],
                        [s["series_id"] for s in series],
                        min_epoch=since,
                        readers=[mine],
                        limit=1000,
                    )
                    if c["comment_id"] in r["comment_ids"] and c["deleted_at"] is None
                ]
                name = conn.execute(
                    "select display_name from principal where principal_id = %s", (r["requested_by"],)
                ).fetchone()["display_name"]
                out.append(
                    {
                        "review_id": r["review_id"],
                        "attempt": row["attempts"],
                        "space_id": r["space_id"],
                        "epoch": r["epoch"],
                        "requested_by": r["requested_by"],
                        "requested_by_name": name,
                        "artifact_id": art["artifact_id"],
                        "uri": art["uri"],
                        "name": art["name"],
                        "render_mode": _mode(art),
                        "edits": edits,
                        "refused": refused,
                        "comments": comments,
                    }
                )
        return out

    def _claimed(conn, review_id: str, attempt: int) -> dict:
        r = conn.execute(
            "select * from artifact_review where review_id = %s for update", (review_id,)
        ).fetchone()
        if not r:
            raise HTTPException(404, "unknown review")
        if r["status"] != "applying" or r["attempts"] != attempt:
            raise HTTPException(409, "this claim is no longer current")
        return r

    @router.post("/v1/reviews/{review_id}/apply-text")
    def apply_stored_text(review_id: str, body: TextIn, _=EdgeOrCoreCaller) -> dict:
        """Make the edits in a text file whose bytes the edge holds, and give back the new text to store."""
        with db.tx() as conn:
            r = _claimed(conn, review_id, body.attempt)
            art = conn.execute(
                "select * from artifact where artifact_id = %s", (r["artifact_id"],)
            ).fetchone()
            mode = _mode(art)
            if mode not in TEXT_MODES:
                raise HTTPException(400, "this document isn't text")
            try:
                content, changes = _apply_text(conn, r, mode, body.content)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            if any(c["status"] == "applied" for c in changes):
                try:
                    if len(content.encode("utf-8")) <= MAX_INLINE_ARTIFACT_BYTES:
                        content, _sha = _sanitize_content(conn, mode, content, art.get("title") or "")
                    else:
                        _reject_nul(content, art.get("title") or "")
                        if not content.strip():
                            raise HTTPException(400, "artifact content cannot be empty")
                        blocked = _scan_inline_dlp(conn, content, art.get("title") or "")
                        if blocked:
                            raise HTTPException(403, blocked)
                    from session_svc.governance.content_guard.checking import classify_and_check_room_content

                    sp = conn.execute(
                        "select * from space where space_id = %s", (art["space_id"],)
                    ).fetchone()
                    if sp:
                        classify_and_check_room_content(
                            conn,
                            space=sp,
                            actor=r.get("requested_by"),
                            texts=[art.get("title") or "", content],
                            existing_label_ids=art.get("label_ids") or [],
                            epoch=int(art["epoch"]),
                            enforce_actor=bool(r.get("requested_by")),
                            enforce_epoch=True,
                            enforce_epoch_on_existing=False,
                            include_space_admission=True,
                        )
                except HTTPException as exc:
                    if exc.status_code == 403:
                        raise HTTPException(422, exc.detail) from exc
                    raise
            return {"content": content, "changes": changes}

    @router.post("/v1/reviews/{review_id}/applied")
    def review_applied(review_id: str, body: AppliedIn, _=EdgeOrCoreCaller) -> dict:
        """The edge wrote the edits into a file (``file``), or found that none fit, or couldn't open it (``error``)."""
        with db.tx() as conn:
            r = _claimed(conn, review_id, body.attempt)
            changes = [c.model_dump() for c in body.changes if c.comment_id in r["comment_ids"]]
            try:
                with conn.transaction():
                    row = (
                        _fail(conn, r, body.error)
                        if body.error
                        else _finish(conn, r, changes, file=body.file)
                    )
            except HTTPException as exc:
                row = _fail(conn, r, str(exc.detail))
            return {"status": row["status"], "artifact_id": row["new_artifact_id"]}
