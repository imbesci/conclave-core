"""The text of uploaded files: stored in sections, read in the background, and shown a page at a time.

A file is registered first, with its bytes already in storage. If its text wasn't sent along, the edge claims it here,
reads it, and posts the text back in batches (``append``), then ``finish`` or ``fail``. A claim that goes quiet is given
to someone else, so a crashed reader delays a file but never loses it. ``notice`` says, in words a person can act on,
what a reader left out: nothing is cut without saying so. ``file.text_ready`` and ``file.text_failed`` events tell other
features when a file's text can be used.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, Literal

import psycopg
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .content_guard import chunk_texts_for_hash, reclassify_artifact_content
from .events import emit
from .helpers import _space
from .live import hub

MAX_FILE_BYTES = 128 * 1024 * 1024  # the edge enforces the limit people see; this only bounds the record
MAX_PAGES = 20_000
MAX_INLINE_SECTIONS = 2_000  # sent with the file when it is small enough to read during the upload
MAX_SECTIONS = 60_000
MAX_SECTION_CHARS = 8_000
MAX_ATTEMPTS = 3
STALE_SECONDS = 180

TextState = Literal["waiting", "reading", "ready", "no_text", "failed"]

INSERT_SECTION = """
    insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
    values (%s, %s, %s, %s, %s, %s, %s, %s) on conflict (chunk_id) do nothing
"""


class SectionIn(BaseModel):
    page: int | None = Field(default=None, ge=1, le=MAX_PAGES)
    ord: int | None = Field(default=None, ge=0, le=MAX_SECTIONS)
    heading: str = Field(default="", max_length=240)
    text: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)


def _clean(value: Any) -> str:
    return str(value or "").replace("\x00", "")


def _insert_sections(conn, art: dict, sections: Iterable[dict[str, Any]], *, start: int = 0) -> int:
    rows = []
    for i, s in enumerate(sections):
        text = _clean(s.get("text")).strip("\r\n")  # leading spaces matter: they keep a table's columns in place
        if text.strip():
            rows.append(
                (
                    f"{art['artifact_id']}#{start + i}", art["artifact_id"], art["space_id"], art["epoch"],
                    s.get("page"), start + i, _clean(s.get("heading"))[:240], text[:MAX_SECTION_CHARS],
                )
            )
    if rows:
        with conn.cursor() as cur:
            cur.executemany(INSERT_SECTION, rows)
    return len(rows)


def _announce(conn, art: dict, state: str) -> None:
    emit(
        conn,
        "file.text_failed" if state == "failed" else "file.text_ready",
        ref_id=art["artifact_id"],
        space_id=art["space_id"],
        epoch=art["epoch"],
        actor=art.get("uploaded_by"),
        label_ids=art["label_ids"],
        payload={"state": state, "kind": art["kind"]},
    )


def store_text(conn, art: dict, sections: list[dict[str, Any]], *, pending: bool = False, notice: str = "") -> str:
    """Record the text that came with a new file, or queue the file to be read. Returns its state.

    ``art`` needs artifact_id, space_id, epoch, label_ids, kind and uploaded_by.
    """
    if pending:
        state, count = "waiting", 0
    else:
        count = _insert_sections(conn, art, sections)
        state = "ready" if count else "no_text"
    conn.execute(
        """insert into file_text (artifact_id, space_id, state, notice, sections, finished_at)
           values (%s, %s, %s, %s, %s, case when %s then null else now() end)""",
        (art["artifact_id"], art["space_id"], state, _clean(notice)[:600], len(sections) if count else 0, pending),
    )
    if not pending:
        _announce(conn, art, state)
    return state


def copy_text(conn, artifact_id: str, new_artifact_id: str, new_space_id: str, epoch: int) -> None:
    """Give a copied file the same text as the original, for a diverged session."""
    conn.execute(
        """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
           select %s || '#' || ord, %s, %s, %s, page, ord, heading, text
           from space_file_chunk where artifact_id = %s""",
        (new_artifact_id, new_artifact_id, new_space_id, epoch, artifact_id),
    )
    conn.execute(
        "insert into file_page_layout (artifact_id, page, lines) select %s, page, lines from file_page_layout where artifact_id = %s",
        (new_artifact_id, artifact_id),
    )
    # A file still being read is read again for the copy.
    conn.execute(
        """insert into file_text (artifact_id, space_id, state, error, notice, sections, pages_read, finished_at)
           select %s, %s, case when state = 'reading' then 'waiting' else state end, error, notice, sections, pages_read, finished_at
           from file_text where artifact_id = %s on conflict (artifact_id) do nothing""",
        (new_artifact_id, new_space_id, artifact_id),
    )


def text_status(conn, artifact_id: str) -> dict:
    """Where reading has got to. A file without a record was made inside Conclave and has no text to wait for."""
    row = conn.execute(
        "select state, error, notice, sections, pages_read from file_text where artifact_id = %s", (artifact_id,)
    ).fetchone()
    return dict(row) if row else {"state": "ready", "error": "", "notice": "", "sections": 0, "pages_read": 0}


def readable_file(conn, space: dict, artifact_id: str, viewer: str) -> dict:
    """The file's row if ``viewer`` may read it now; otherwise 404, whatever the reason."""
    from .viewer_access import visible_artifact

    art, _space_row, _mine = visible_artifact(conn, artifact_id, viewer, space_id=space["space_id"])
    return art


class ClaimIn(BaseModel):
    kinds: list[str] = Field(default_factory=list, max_length=20)


class LayoutIn(BaseModel):
    page: int = Field(ge=1, le=MAX_PAGES)
    lines: list[tuple[str, float, float, float, float]] = Field(max_length=2_000)  # text, left, top, width, height


class AppendIn(BaseModel):
    claim: str = Field(min_length=1, max_length=80)
    from_ord: int = Field(ge=0, le=MAX_SECTIONS)
    sections: list[SectionIn] = Field(default_factory=list, max_length=MAX_INLINE_SECTIONS)
    pages_read: int = Field(default=0, ge=0, le=1_000_000)
    layouts: list[LayoutIn] = Field(default_factory=list, max_length=100)  # where the lines of scanned pages are


class FinishIn(BaseModel):
    claim: str = Field(min_length=1, max_length=80)
    page_count: int | None = Field(default=None, ge=0, le=MAX_PAGES)
    meta: dict[str, Any] = Field(default_factory=dict)
    notice: str = Field(default="", max_length=600)


class FailIn(BaseModel):
    claim: str = Field(min_length=1, max_length=80)
    error: str = Field(min_length=1, max_length=400)
    retry: bool = False  # a passing problem, such as storage being unreachable
    discard: bool = False  # not a genuine file of its kind, so its bytes must not be handed out


class ReadAgainIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)


def build_file_text_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ---------------------------------------------------------------- the background reader
    @router.post("/v1/file-text/claim")
    def claim_file(body: ClaimIn, _=EdgeOrCoreCaller) -> dict:
        """The next file to read, or ``{"file": null}``. Rooms take turns, so one huge upload doesn't hold up the rest."""
        with db.tx() as conn:
            for lost in conn.execute(
                """update file_text f set state = 'failed', claim = null, finished_at = now(),
                          sections = 0, pages_read = 0,
                          error = 'Reading this file kept stopping part-way. It may be damaged or too complex.'
                   from artifact a
                   where a.artifact_id = f.artifact_id and f.state = 'reading' and f.attempts >= %s
                     and f.claimed_at < now() - make_interval(secs => %s)
                   returning a.artifact_id, a.space_id, a.epoch, a.label_ids, a.kind, a.uploaded_by""",
                (MAX_ATTEMPTS, STALE_SECONDS),
            ).fetchall():
                conn.execute("delete from space_file_chunk where artifact_id = %s", (lost["artifact_id"],))
                # R3-8: Never downgrade an already-'ready' file to 'failed' if a stale re-read is abandoned.
                conn.execute(
                    "update artifact set classification_state = 'failed' where artifact_id = %s and classification_state <> 'ready'",
                    (lost["artifact_id"],),
                )
                _announce(conn, lost, "failed")
                hub.publish_space_event(
                    lost["space_id"],
                    "file_text",
                    epoch=lost["epoch"],
                    vis_epoch=lost["epoch"],
                    vis_labels=lost["label_ids"],
                    conn=conn,
                )
            row = conn.execute(
                """
                select f.artifact_id from file_text f
                where f.state = 'waiting'
                   or (f.state = 'reading' and f.claimed_at < now() - make_interval(secs => %s))
                order by f.later,
                         (select count(*) from file_text b where b.space_id = f.space_id and b.state = 'reading'),
                         f.created_at
                limit 1 for update of f skip locked
                """,
                (STALE_SECONDS,),
            ).fetchone()
            if not row:
                return {"file": None}
            claim = new_id("rdc")
            conn.execute(
                """update file_text set state = 'reading', claim = %s, claimed_at = now(), attempts = attempts + 1,
                          sections = 0, pages_read = 0, error = '', notice = '' where artifact_id = %s""",
                (claim, row["artifact_id"]),
            )
            conn.execute("delete from space_file_chunk where artifact_id = %s", (row["artifact_id"],))
            conn.execute("delete from file_page_layout where artifact_id = %s", (row["artifact_id"],))
            art = conn.execute(
                "select artifact_id, space_id, epoch, label_ids, uri, name, kind, size_bytes, uploaded_by from artifact where artifact_id = %s",
                (row["artifact_id"],),
            ).fetchone()
            from .features import is_feature_enabled, is_firm_feature_enabled

            if art.get("uploaded_by"):
                ocr_enabled = is_feature_enabled(conn, "ocr_scans", art["uploaded_by"], space_id=art["space_id"])
            else:
                ocr_enabled = is_firm_feature_enabled(conn, "ocr_scans")
            hub.publish_space_event(
                art["space_id"],
                "file_text",
                epoch=art["epoch"],
                vis_epoch=art["epoch"],
                vis_labels=art["label_ids"],
                conn=conn,
            )
            return {
                "file": {k: v for k, v in art.items() if k != "label_ids"}
                | {"claim": claim, "ocr_enabled": ocr_enabled}
            }

    def _claimed(conn, artifact_id: str, claim: str) -> tuple[dict, dict]:
        row = conn.execute("select * from file_text where artifact_id = %s for update", (artifact_id,)).fetchone()
        if not row or row["state"] != "reading" or row["claim"] != claim:
            raise HTTPException(409, "someone else is reading this file now")
        art = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
        return row, art

    @router.post("/v1/file-text/{artifact_id}/sections")
    def append_sections(artifact_id: str, body: AppendIn, _=EdgeOrCoreCaller) -> dict:
        """Add the next batch. Sending the same batch twice adds it once. An empty batch just says "still reading"."""
        # R3-M-b: Retry briefly on transient Postgres deadlocks against concurrent promotion/writes.
        for _attempt in range(3):
            try:
                with db.tx() as conn:
                    row, art = _claimed(conn, artifact_id, body.claim)
                    if body.from_ord > row["sections"]:
                        raise HTTPException(409, "a batch is missing")
                    total = max(row["sections"], body.from_ord + len(body.sections))
                    if total > MAX_SECTIONS:
                        raise HTTPException(413, "too many sections")
                    _insert_sections(conn, art, [s.model_dump() for s in body.sections], start=body.from_ord)
                    if body.sections:
                        batch_texts = chunk_texts_for_hash(body.sections)
                        # Keep classification_state='pending' until finish_file screens all sections across batch boundaries (P2-H5).
                        new_labels, changed, _ep_ok = reclassify_artifact_content(
                            conn,
                            art,
                            texts=batch_texts,
                            mark_ready_if_permitted=False,
                            compute_text_hash=False,
                        )
                        if changed:
                            art = {**dict(art), "label_ids": new_labels}
                            hub.publish_space_event(
                                art["space_id"],
                                "file_text",
                                epoch=art["epoch"],
                                vis_epoch=art["epoch"],
                                vis_labels=new_labels,
                                conn=conn,
                            )
                    for lay in body.layouts:
                        conn.execute(
                            """insert into file_page_layout (artifact_id, page, lines) values (%s, %s, %s)
                               on conflict (artifact_id, page) do update set lines = excluded.lines""",
                            (artifact_id, lay.page, json.dumps(lay.lines).replace("\\u0000", "")),
                        )
                    conn.execute(
                        "update file_text set sections = %s, pages_read = %s, claimed_at = now() where artifact_id = %s",
                        (total, max(row["pages_read"], body.pages_read), artifact_id),
                    )
                    return {"sections": total}
            except psycopg.errors.DeadlockDetected:
                if _attempt == 2:
                    raise
        raise HTTPException(500, "unexpected retry exhaustion")

    @router.post("/v1/file-text/{artifact_id}/finish")
    def finish_file(artifact_id: str, body: FinishIn, _=EdgeOrCoreCaller) -> dict:
        # R3-M-b: Retry briefly on transient Postgres deadlocks against concurrent promotion/writes.
        for _attempt in range(3):
            try:
                with db.tx() as conn:
                    row, art = _claimed(conn, artifact_id, body.claim)
                    meta_mips = body.meta.get("sensitivity_labels") if isinstance(body.meta, dict) else None
                    mip_list = [str(s) for s in meta_mips if isinstance(s, str)] if isinstance(meta_mips, list) else []
                    raw_sheets = body.meta.get("sheets") if isinstance(body.meta, dict) else None
                    sheet_names = [str(x) for x in raw_sheets if isinstance(x, str)] if isinstance(raw_sheets, list) else []
                    # Re-scan ALL extracted chunks together (catching cross-batch splits) + sheet names + MIP sensitivity labels!
                    all_chunks = conn.execute(
                        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
                        (artifact_id,),
                    ).fetchall()
                    # R3-3: Canonical interleaved chunk text helper matching uploads.py & stored_files.py!
                    all_texts = chunk_texts_for_hash(all_chunks)
                    state = "ready" if row["sections"] else "no_text"
                    incomplete_meta = bool(
                        isinstance(body.meta, dict)
                        and (body.meta.get("no_text") or body.meta.get("truncated") or body.meta.get("unreadable_pages"))
                    )
                    was_ready = (art.get("classification_state") or "") == "ready"
                    complete_read = state == "ready" and not incomplete_meta
                    try:
                        # Only promote classification_state to 'ready' when full text was actually extracted AND permitted (P2-H5, P2-N6).
                        # Unreadable/no_text/truncated initial reads stay uploader-only ('failed'). If re-reading an already-'ready'
                        # file finds no text/truncation WITHOUT discovering unpermitted labels, keep it 'ready' (P2-N7).
                        new_labels, changed, ep_permitted = reclassify_artifact_content(
                            conn,
                            art,
                            texts=all_texts,
                            extra_scan_texts=sheet_names,
                            sensitivity_labels=mip_list,
                            mark_ready_if_permitted=(complete_read or was_ready),
                        )
                        if changed:
                            art = {**dict(art), "label_ids": new_labels}
                        if not complete_read and ep_permitted and not was_ready:
                            conn.execute(
                                "update artifact set classification_state = 'failed' where artifact_id = %s",
                                (artifact_id,),
                            )
                    except HTTPException:
                        # Unmapped MIP sensitivity label discovered during async extraction -> quarantine & fail closed.
                        # Share fail_file's shared-URI guard so forked copies never lose their underlying bytes (P2-H6).
                        shared = conn.execute(
                            "select 1 from artifact where uri = %s and artifact_id <> %s limit 1", (art["uri"], artifact_id)
                        ).fetchone()
                        conn.execute("delete from space_file_chunk where artifact_id = %s", (artifact_id,))
                        conn.execute(
                            """update file_text set state = 'failed', claim = null, finished_at = now(),
                                      sections = 0, pages_read = 0,
                                      error = 'This content is restricted and cannot be shared in this room.'
                               where artifact_id = %s""",
                            (artifact_id,),
                        )
                        conn.execute(
                            "update artifact set uri = '', classification_state = 'failed' where artifact_id = %s",
                            (artifact_id,),
                        )
                        _announce(conn, art, "failed")
                        hub.publish_space_event(
                            art["space_id"],
                            "file_text",
                            epoch=art["epoch"],
                            vis_epoch=art["epoch"],
                            vis_labels=art["label_ids"],
                            conn=conn,
                        )
                        return {"state": "failed", "delete_bytes": not shared}
                    conn.execute(
                        """update file_text set state = %s, notice = %s, claim = null, finished_at = now() where artifact_id = %s""",
                        (state, _clean(body.notice), artifact_id),
                    )
                    conn.execute(
                        "update artifact set page_count = coalesce(%s, page_count), meta = meta || %s::jsonb where artifact_id = %s",
                        (body.page_count, json.dumps(body.meta).replace("\\u0000", ""), artifact_id),
                    )
                    _announce(conn, art, state)
                    hub.publish_space_event(
                        art["space_id"],
                        "file_text",
                        epoch=art["epoch"],
                        vis_epoch=art["epoch"],
                        vis_labels=art["label_ids"],
                        conn=conn,
                    )
                    return {"state": state}
            except psycopg.errors.DeadlockDetected:
                if _attempt == 2:
                    raise
        raise HTTPException(500, "unexpected retry exhaustion")

    @router.post("/v1/file-text/{artifact_id}/fail")
    def fail_file(artifact_id: str, body: FailIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            row, art = _claimed(conn, artifact_id, body.claim)
            again = body.retry and row["attempts"] < MAX_ATTEMPTS
            conn.execute(
                """update file_text set state = %s, error = %s, claim = null,
                          finished_at = case when %s then null else now() end where artifact_id = %s""",
                ("waiting" if again else "failed", "" if again else _clean(body.error), again, artifact_id),
            )
            if not again:
                conn.execute("delete from space_file_chunk where artifact_id = %s", (artifact_id,))
                conn.execute("update file_text set sections = 0, pages_read = 0 where artifact_id = %s", (artifact_id,))
                shared = conn.execute(
                    "select 1 from artifact where uri = %s and artifact_id <> %s limit 1", (art["uri"], artifact_id)
                ).fetchone()
                if body.discard:
                    conn.execute(
                        "update artifact set uri = '', classification_state = 'failed' where artifact_id = %s",
                        (artifact_id,),
                    )
                elif (art.get("classification_state") or "") != "ready":
                    # P2-N7: Do not downgrade an already-'ready' file to 'failed' on a transient re-read failure.
                    conn.execute(
                        "update artifact set classification_state = 'failed' where artifact_id = %s",
                        (artifact_id,),
                    )
                _announce(conn, art, "failed")
                hub.publish_space_event(
                    art["space_id"],
                    "file_text",
                    epoch=art["epoch"],
                    vis_epoch=art["epoch"],
                    vis_labels=art["label_ids"],
                    conn=conn,
                )
                return {"state": "failed", "delete_bytes": body.discard and not shared}
            return {"state": "waiting", "delete_bytes": False}

    # ---------------------------------------------------------------- reading a file's text
    @router.get("/v1/spaces/{space_id}/uploads/{artifact_id}/scanned-pages")
    def scanned_pages(space_id: str, artifact_id: str, viewer: str, page: int | None = None, _=EdgeOrCoreCaller) -> dict:
        """Which pages were read from a picture, and with ``page`` where that page's lines are."""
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
        limit = max(1, min(limit, 100))
        with db.tx() as conn:
            art = readable_file(conn, _space(conn, space_id), artifact_id, viewer)
            status = text_status(conn, artifact_id)
            found: list[dict] = []
            start = max(0, from_ord or 0)
            if find and find.strip():
                needle = " ".join(find.replace("\x00", "").split())[:200]  # a table's columns are any number of spaces apart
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
                    "select min(ord) as o from space_file_chunk where artifact_id = %s and page >= %s", (artifact_id, page)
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

    @router.post("/v1/spaces/{space_id}/uploads/{artifact_id}/read-again")
    def read_again(space_id: str, artifact_id: str, body: ReadAgainIn, _=EdgeOrCoreCaller) -> dict:
        """Queue a file to be read again, after a failure or when only part of it was read."""
        with db.tx() as conn:
            space = _space(conn, space_id)
            art = readable_file(conn, space, artifact_id, body.viewer)
            # P2-N7: Only the uploader can queue a re-read so other members cannot hide someone else's file.
            if art.get("uploaded_by") != body.viewer:
                raise HTTPException(403, "Only the uploader can re-read this file.")
            if not art["uploaded_by"] or not art["uri"]:
                raise HTTPException(409, "This file wasn't kept, so it can't be read again. Upload it again instead.")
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

    return router
