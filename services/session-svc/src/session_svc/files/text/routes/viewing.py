from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.files.text.schemas import ReadAgainIn
from session_svc.files.text.storage import readable_file, text_status
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.lookups import _space


def _scanned_pages(space_id: str, artifact_id: str, viewer: str, page: int | None, db: Database) -> dict:
    with db.tx() as conn:
        readable_file(conn, _space(conn, space_id), artifact_id, viewer)
        if page is None:
            rows = conn.execute(
                "select page from file_page_layout where artifact_id = %s order by page", (artifact_id,)
            ).fetchall()
            return {"pages": [r["page"] for r in rows]}
        row = conn.execute(
            "select lines from file_page_layout where artifact_id = %s and page = %s", (artifact_id, page)
        ).fetchone()
        return {"page": page, "lines": row["lines"] if row else []}


def _read_text(
    space_id: str,
    artifact_id: str,
    viewer: str,
    page: int | None,
    from_ord: int | None,
    before_ord: int | None,
    find: str | None,
    limit: int,
    db: Database,
) -> dict:
    limit = max(1, min(limit, 100))
    with db.tx() as conn:
        art = readable_file(conn, _space(conn, space_id), artifact_id, viewer)
        status = text_status(conn, artifact_id)
        found: list[dict] = []
        start = max(0, from_ord or 0)
        if find and find.strip():
            needle = " ".join(find.replace("\x00", "").split())[:200]
            pattern = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            found = conn.execute(
                """select ord, page, heading from space_file_chunk
                       where artifact_id = %s and regexp_replace(text, '\\s+', ' ', 'g') ilike %s escape '\\'
                       order by ord limit 200""",
                (artifact_id, f"%{pattern}%"),
            ).fetchall()
            after = [f for f in found if f["ord"] >= start]
            start = max(0, (after or found)[0]["ord"] - 1) if found else start
        elif page is not None:
            first = conn.execute(
                "select min(ord) as o from space_file_chunk where artifact_id = %s and page >= %s",
                (artifact_id, page),
            ).fetchone()
            start = first["o"] if first["o"] is not None else start
        if before_ord is not None:
            chunks = conn.execute(
                """select * from (
                         select chunk_id, page, ord, heading, text from space_file_chunk
                         where artifact_id = %s and ord < %s order by ord desc limit %s) w order by ord""",
                (artifact_id, before_ord, limit),
            ).fetchall()
        else:
            chunks = conn.execute(
                """select chunk_id, page, ord, heading, text from space_file_chunk
                       where artifact_id = %s and ord >= %s order by ord limit %s""",
                (artifact_id, start, limit),
            ).fetchall()
        edge = conn.execute(
            "select min(ord) as first, max(ord) as last, count(*) as n, max(page) as last_page from space_file_chunk where artifact_id = %s",
            (artifact_id,),
        ).fetchone()
        return {
            "artifact_id": artifact_id,
            "name": art["name"],
            "kind": art["kind"],
            "page_count": art["page_count"],
            "last_page_with_text": edge["last_page"],
            **status,
            "sections": edge["n"],
            "chunks": chunks,
            "has_before": bool(chunks) and chunks[0]["ord"] > edge["first"],
            "has_after": bool(chunks) and chunks[-1]["ord"] < edge["last"],
            "matches": [{"ord": f["ord"], "page": f["page"], "heading": f["heading"]} for f in found],
        }


def _read_again(space_id: str, artifact_id: str, body: ReadAgainIn, db: Database) -> dict:
    with db.tx() as conn:
        space = _space(conn, space_id)
        art = readable_file(conn, space, artifact_id, body.viewer)
        if art.get("uploaded_by") != body.viewer:
            raise HTTPException(403, "Only the uploader can re-read this file.")
        if not art["uploaded_by"] or not art["uri"]:
            raise HTTPException(
                409, "This file wasn't kept, so it can't be read again. Upload it again instead."
            )
        conn.execute(
            """insert into file_text (artifact_id, space_id) values (%s, %s)
                   on conflict (artifact_id) do update
                     set state = 'waiting', error = '', notice = '', attempts = 0, finished_at = null, later = false
                     where file_text.state in ('ready', 'no_text', 'failed')""",
            (artifact_id, space_id),
        )
        hub.publish_space_event(
            space_id,
            "file_text",
            epoch=art["epoch"],
            vis_epoch=art["epoch"],
            vis_labels=art["label_ids"],
            conn=conn,
        )
        return text_status(conn, artifact_id)


def add_viewing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/spaces/{space_id}/uploads/{artifact_id}/scanned-pages")
    def scanned_pages(
        space_id: str, artifact_id: str, viewer: str, page: int | None = None, _=EdgeOrCoreCaller
    ) -> dict:
        """Which pages were read from a picture, and with ``page`` where that page's lines are."""
        return _scanned_pages(space_id, artifact_id, viewer, page, db)

    @router.get("/v1/spaces/{space_id}/uploads/{artifact_id}/text")
    def read_text(
        space_id: str,
        artifact_id: str,
        viewer: str,
        page: int | None = None,
        from_ord: int | None = None,
        before_ord: int | None = None,
        find: str | None = None,
        limit: int = 40,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """A window of a file's text: from ``page``, from or up to a section, or around the first match of ``find``."""
        return _read_text(space_id, artifact_id, viewer, page, from_ord, before_ord, find, limit, db)

    @router.post("/v1/spaces/{space_id}/uploads/{artifact_id}/read-again")
    def read_again(space_id: str, artifact_id: str, body: ReadAgainIn, _=EdgeOrCoreCaller) -> dict:
        """Queue a file to be read again, after a failure or when only part of it was read."""
        return _read_again(space_id, artifact_id, body, db)
