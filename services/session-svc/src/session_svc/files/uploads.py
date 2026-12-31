"""In-room file uploads: registering a stored file, skipping ones the room already has, listing and previewing them.

Security invariants:
* Only an active member of ``space_id`` may upload files to it.
* Private-room uploads carry ``space.current_epoch`` and ``label_ids = []``; newcomers joining at a later epoch
  never see pre-join files (enforced on list, download, preview, AND agent room_files search/read via
  ``artifact.epoch >= max(joined_epoch)`` across all current private-room members).
* Division-space uploads automatically intern the division's declared admission label(s) so files uploaded to a
  division space carry that division's label on taint/flow-check/share.

How a file's text is read and stored is in ``file_text``; how agents search and read it is in ``room_files``.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.files.stored_files import clean_name
from session_svc.files.text.storage import (
    MAX_FILE_BYTES,
    MAX_INLINE_SECTIONS,
    MAX_PAGES,
    SectionIn,
    readable_file,
    store_text,
    text_status,
)
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import chunk_texts_for_hash, normalized_text_sha256
from session_svc.live.hub import hub

MAX_FILES_LISTED = 200
MAX_KNOWN_HASHES = 1_000


def _division_upload_labels(conn, space: dict) -> list[int]:
    """Attach declared admission label(s) to uploads in division spaces and deal-bound private rooms."""
    return space_admission_labels(conn, space)


def _escape_ilike(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _room_file_min_epoch(conn, space: dict) -> int:
    """In private rooms, agents may only read uploads from the epoch of the newest current member onward."""
    if space["kind"] != "private":
        return 0
    row = conn.execute(
        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
        (space["space_id"],),
    ).fetchone()
    return int(row["m"]) if row else 0


class SpaceUploadIn(BaseModel):
    uploaded_by: str = Field(min_length=1, max_length=120)
    uri: str = Field(min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(min_length=1, max_length=40)
    size_bytes: int = Field(ge=0, le=MAX_FILE_BYTES)
    page_count: int | None = Field(default=None, ge=0, le=MAX_PAGES)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[SectionIn] = Field(default_factory=list, max_length=MAX_INLINE_SECTIONS)
    text_pending: bool = False
    notice: str = Field(default="", max_length=600)
    skip_known: bool = False
    post_message: bool = True
    caption: str | None = Field(default=None, max_length=2000)
    label_groups: list[str] = Field(default_factory=list, max_length=50)
    source_any_of_groups: list[str] = Field(default_factory=list, max_length=100)
    sensitivity_labels: list[str] = Field(default_factory=list, max_length=50)
    idempotency_key: str = Field(default="", max_length=240)


class KnownFilesIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    sha256s: list[str] = Field(min_length=1, max_length=MAX_KNOWN_HASHES)


def known_files(conn, space: dict, viewer: str, sha256s: list[str]) -> dict[str, dict]:
    """Files with these contents that ``viewer`` and the room's agents can use now, by hash.

    A copy from before the newest member joined doesn't count: uploading it again is how a private room shares it with
    them. One whose text couldn't be read doesn't count either, so it can be tried again.
    """
    rows = conn.execute(
        """select a.artifact_id, a.name, a.label_ids, a.content_sha256 from artifact a left join file_text f using (artifact_id)
           where a.space_id = %s and a.content_sha256 = any(%s) and a.content_sha256 <> '' and a.epoch >= %s
             and a.uploaded_by is not null and a.deleted_at is null
             and (a.classification_state = 'ready' or a.uploaded_by = %s)
             and coalesce(f.state, 'ready') <> 'failed'
           order by a.created_at""",
        (space["space_id"], sha256s, _room_file_min_epoch(conn, space), viewer),
    ).fetchall()
    mine = viewer_permitted(conn, viewer) if rows else set()
    out: dict[str, dict] = {}
    for r in rows:
        if label_set_readable(r["label_ids"], mine):
            out.setdefault(r["content_sha256"], {"artifact_id": r["artifact_id"], "name": r["name"]})
    return out


def build_uploads_router(db, _space_fn) -> APIRouter:
    router = APIRouter()

    def _member(conn, space_id: str, principal_id: str) -> dict | None:
        return conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, principal_id),
        ).fetchone()

    @router.post("/v1/spaces/{space_id}/uploads", status_code=201)
    def register_upload(space_id: str, body: SpaceUploadIn, _=EdgeOrCoreCaller) -> dict:
        filename = clean_name(body.name, "upload")
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import room_scope

            space, _min_epoch, _mine = room_scope(
                conn, space_id, body.uploaded_by, not_member_status=403, not_member_detail="not a member"
            )
            from session_svc.documents.artifacts.render_modes import infer_mime_type, infer_render_mode

            idem_key = (body.idempotency_key or str(body.meta.get("import_idempotency_key") or "")).strip()
            if idem_key:
                body.meta["import_idempotency_key"] = idem_key
                conn.execute(
                    "select pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"upload_idem:{space_id}:{idem_key}",),
                )
                existing_idem = conn.execute(
                    """select artifact_id, name from artifact
                       where space_id = %s and deleted_at is null
                         and meta->>'import_idempotency_key' = %s
                       order by created_at limit 1""",
                    (space_id, idem_key),
                ).fetchone()
                if existing_idem:
                    return {
                        "artifact_id": existing_idem["artifact_id"],
                        "name": existing_idem["name"],
                        "space_id": space_id,
                        "already_here": True,
                    }

            sha = str(body.meta.get("raw_sha256") or "")
            interleaved_chunks = chunk_texts_for_hash(body.chunks)
            text_hash = normalized_text_sha256(interleaved_chunks)
            prior_labels: set[int] = set()
            prior_chunk_texts: list[str] = []
            if sha:
                conn.execute("select pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"{space_id}:{sha}",))
                prior_rows = conn.execute(
                    """select artifact_id, space_id, label_ids, meta from artifact
                       where content_sha256 = %s and content_sha256 <> ''""",
                    (sha,),
                ).fetchall()
                for pr in prior_rows:
                    prior_labels |= set(pr["label_ids"] or [])
                    pm = pr["meta"] if isinstance(pr["meta"], dict) else {}
                    if pm.get("no_reshare") or pm.get("released"):
                        msg = (
                            "Compliance-released items cannot be re-uploaded into this room."
                            if (
                                pr["space_id"] == space_id or label_set_readable(pr["label_ids"] or [], _mine)
                            )
                            else "This content is restricted and cannot be shared in this room."
                        )
                        raise HTTPException(403, msg)
                if prior_rows and (body.text_pending or not body.chunks):
                    crows = conn.execute(
                        """select heading, text from space_file_chunk
                           where artifact_id = any(%s) order by ord""",
                        ([pr["artifact_id"] for pr in prior_rows],),
                    ).fetchall()
                    for cr in crows:
                        if cr.get("heading"):
                            prior_chunk_texts.append(cr["heading"])
                        if cr.get("text"):
                            prior_chunk_texts.append(cr["text"])
            if text_hash:
                prior_txt = conn.execute(
                    """select space_id, label_ids, meta from artifact
                       where text_sha256 = %s""",
                    (text_hash,),
                ).fetchall()
                for pr in prior_txt:
                    prior_labels |= set(pr["label_ids"] or [])
                    pm = pr["meta"] if isinstance(pr["meta"], dict) else {}
                    if pm.get("no_reshare") or pm.get("released"):
                        msg = (
                            "Compliance-released items cannot be re-uploaded into this room."
                            if (
                                pr["space_id"] == space_id or label_set_readable(pr["label_ids"] or [], _mine)
                            )
                            else "This content is restricted and cannot be shared in this room."
                        )
                        raise HTTPException(403, msg)

            meta_mips = body.meta.get("sensitivity_labels")
            all_mips = [
                *body.sensitivity_labels,
                *(meta_mips if isinstance(meta_mips, list) else []),
            ]
            raw_sheets = body.meta.get("sheets")
            sheet_names = (
                [str(x) for x in raw_sheets if isinstance(x, str)] if isinstance(raw_sheets, list) else []
            )
            scan_texts = [
                filename,
                body.caption or "",
                *sheet_names,
                *interleaved_chunks,
                *prior_chunk_texts,
            ]
            label_ids = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.uploaded_by,
                texts=scan_texts,
                sensitivity_labels=all_mips,
                explicit_groups=body.label_groups,
                source_any_of_groups=body.source_any_of_groups,
                existing_label_ids=prior_labels,
                include_space_admission=True,
            )
            if body.skip_known and sha:
                known = known_files(conn, space, body.uploaded_by, [sha]).get(sha)
                if known:
                    if label_ids:
                        conn.execute(
                            """update artifact
                                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                                where artifact_id = %s""",
                            (label_ids, known["artifact_id"]),
                        )
                    return {**known, "space_id": space_id, "already_here": True}
            artifact_id = new_id("art")
            epoch = int(space["current_epoch"])
            rmode = infer_render_mode(body.kind, filename)
            mime = infer_mime_type(rmode, filename)
            incomplete_read = bool(
                body.meta.get("no_text") or body.meta.get("truncated") or body.meta.get("unreadable_pages")
            )
            classification_state = (
                "pending" if body.text_pending else ("failed" if incomplete_read else "ready")
            )
            conn.execute("select set_config('conclave.actor', %s, true)", (body.uploaded_by,))
            conn.execute(
                """
                insert into artifact (
                    artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                    uploaded_by, page_count, meta, series_id, version, title, mime_type, content_sha256,
                    render_mode, classification_state, text_sha256
                )
                values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s, %s, %s, %s)
                """,
                (
                    artifact_id,
                    space_id,
                    epoch,
                    label_ids,
                    body.uri,
                    body.kind,
                    filename,
                    body.size_bytes,
                    body.uploaded_by,
                    body.page_count,
                    json.dumps(body.meta),
                    artifact_id,
                    filename,
                    mime,
                    sha,
                    rmode,
                    classification_state,
                    text_hash,
                ),
            )
            state = store_text(
                conn,
                {
                    "artifact_id": artifact_id,
                    "space_id": space_id,
                    "epoch": epoch,
                    "label_ids": label_ids,
                    "kind": body.kind,
                    "uploaded_by": body.uploaded_by,
                },
                [c.model_dump() for c in body.chunks],
                pending=body.text_pending,
                notice=body.notice,
            )
            message_id: str | None = None
            if body.post_message:
                message_id = new_id("msg")
                att = {
                    "artifact_id": artifact_id,
                    "series_id": artifact_id,
                    "version": 1,
                    "name": filename,
                    "title": filename,
                    "kind": body.kind,
                    "render_mode": rmode,
                    "mime_type": mime,
                    "size_bytes": body.size_bytes,
                    "page_count": body.page_count,
                    "chunk_count": len(body.chunks),
                    "meta": body.meta,
                }
                msg_body = {
                    "text": (body.caption or "").strip() or f"Shared {filename}",
                    "attachments": [att],
                }
                conn.execute(
                    """
                    insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
                    values (%s, %s, %s, %s, 'chat', %s, %s)
                    """,
                    (message_id, space_id, epoch, body.uploaded_by, json.dumps(msg_body), label_ids),
                )
            hub.publish_space_event(space_id, "upload", epoch=epoch, conn=conn)
            return {
                "artifact_id": artifact_id,
                "series_id": artifact_id,
                "version": 1,
                "space_id": space_id,
                "epoch": epoch,
                "name": filename,
                "title": filename,
                "kind": body.kind,
                "render_mode": rmode,
                "mime_type": mime,
                "content_sha256": sha,
                "size_bytes": body.size_bytes,
                "page_count": body.page_count,
                "chunk_count": len(body.chunks),
                "text_state": state,
                "notice": body.notice,
                "meta": body.meta,
                "label_ids": label_ids,
                "uploaded_by": body.uploaded_by,
                "message_id": message_id,
                "already_here": False,
            }

    @router.post("/v1/spaces/{space_id}/files/known")
    def which_are_known(space_id: str, body: KnownFilesIn, _=EdgeOrCoreCaller) -> dict:
        """Which of these files the room already has, so a bulk upload needn't send them again."""
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import room_scope

            space, _min_epoch, _mine = room_scope(conn, space_id, body.viewer)
            known = known_files(conn, space, body.viewer, [s[:80] for s in body.sha256s])
            return {"known": [{"sha256": sha, **f} for sha, f in known.items()]}

    @router.get("/v1/spaces/{space_id}/files")
    def list_files(
        space_id: str,
        viewer: str,
        q: str = "",
        state: Literal["", "waiting", "reading", "ready", "no_text", "failed"] = "",
        usable: bool = False,
        limit: int = 100,
        offset: int = 0,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """The room's uploaded files the viewer can read, newest first, with how far reading each one has got.

        ``usable`` leaves out files from before the newest member joined, which agents here can't read.
        """
        limit, offset = max(1, min(limit, MAX_FILES_LISTED)), max(0, min(offset, 1_000_000))
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import room_scope

            space, floor, mine = room_scope(conn, space_id, viewer)
            if usable:
                floor = max(floor, _room_file_min_epoch(conn, space))
            readable = sorted(mine)
            seen = """
                from artifact a left join file_text f using (artifact_id)
                where a.space_id = %(space)s and a.uploaded_by is not null and a.inline_content is null
                  and a.deleted_at is null
                  and (a.classification_state = 'ready' or a.uploaded_by = %(viewer)s)
                  and a.epoch >= %(floor)s and a.label_ids <@ %(readable)s::int[]
            """
            args = {
                "space": space_id,
                "viewer": viewer,
                "floor": floor,
                "readable": readable,
                "state": state,
                "limit": limit,
                "offset": offset,
                "q": f"%{_escape_ilike(q.strip()[:200].replace(chr(0), ''))}%",
            }
            counts = {
                r["state"]: r["n"]
                for r in conn.execute(
                    f"select coalesce(f.state, 'ready') as state, count(*)::int as n {seen} group by 1", args
                ).fetchall()
            }
            rows = conn.execute(
                f"""
                select a.artifact_id, a.name, a.kind, a.size_bytes, a.page_count, a.uploaded_by, a.created_at, a.version,
                       coalesce(f.state, 'ready') as text_state, coalesce(f.error, '') as error,
                       coalesce(f.notice, '') as notice, coalesce(f.pages_read, 0) as pages_read
                {seen} and (%(state)s = '' or coalesce(f.state, 'ready') = %(state)s) and a.name ilike %(q)s escape '\'
                order by a.created_at desc, a.artifact_id limit %(limit)s offset %(offset)s
                """,
                args,
            ).fetchall()
            return {"files": rows, "counts": counts, "total": sum(counts.values())}

    @router.get("/v1/spaces/{space_id}/uploads/{artifact_id}")
    def get_upload_preview(
        space_id: str,
        artifact_id: str,
        viewer: str,
        page: int | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        with db.tx() as conn:
            art = readable_file(conn, _space_fn(conn, space_id, for_update=False), artifact_id, viewer)
            start_ord = 0
            if page is not None and page >= 1:
                first_row = conn.execute(
                    "select min(ord) as min_ord from space_file_chunk where artifact_id = %s and page >= %s",
                    (artifact_id, page),
                ).fetchone()
                start_ord = max(0, int(first_row["min_ord"]) - 2) if first_row["min_ord"] is not None else 0
            chunks = conn.execute(
                """
                select chunk_id, page, ord, heading, text
                from space_file_chunk
                where artifact_id = %s and ord >= %s
                order by ord
                limit 80
                """,
                (artifact_id, start_ord),
            ).fetchall()
            status = text_status(conn, artifact_id)
            return {
                "artifact_id": art["artifact_id"],
                "space_id": art["space_id"],
                "epoch": art["epoch"],
                "name": art["name"],
                "kind": art["kind"],
                "size_bytes": art["size_bytes"],
                "page_count": art.get("page_count"),
                "uploaded_by": art.get("uploaded_by"),
                "meta": art.get("meta") or {},
                "created_at": art["created_at"],
                "text_state": status["state"],
                "notice": status["error"] or status["notice"],
                "chunks": chunks,
            }

    return router
