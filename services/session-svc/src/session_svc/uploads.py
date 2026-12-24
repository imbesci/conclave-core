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

import itertools
import json
import re
from typing import Any, Literal

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .file_text import (
    MAX_FILE_BYTES,
    MAX_INLINE_SECTIONS,
    MAX_PAGES,
    SectionIn,
    readable_file,
    store_text,
    text_status,
)
from .live import hub

MAX_FILES_LISTED = 200
MAX_KNOWN_HASHES = 1_000
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


def _intern_label(conn, all_of: list[str], any_of: list[str]) -> int:
    return int(intern_label(conn, Label.of(all_of, any_of)))


def _division_upload_labels(conn, space: dict) -> list[int]:
    """Attach the division's declared admission label(s) to files uploaded into a division space.

    Converts DNF admission (e.g. ``[[A], [B, C]]``) into equivalent conjunctive labels (``any_of=[A,B]`` AND
    ``any_of=[A,C]``) so every member who satisfies any admission alternative can read the upload and no outsider can.
    """
    if space["kind"] != "division":
        return []
    admission = [sorted(set(alt)) for alt in (space.get("admission") or []) if isinstance(alt, list) and alt]
    if not admission:
        return []
    if len(admission) == 1:
        return [_intern_label(conn, admission[0], [])]
    if all(len(alt) == 1 for alt in admission):
        return [_intern_label(conn, [], [alt[0] for alt in admission])]
    # Exact DNF -> CNF conversion via Cartesian product when compact (<= 16 clauses).
    prod_size = 1
    for alt in admission:
        prod_size *= len(alt)
    if prod_size <= 16:
        clauses: list[tuple[str, ...]] = []
        seen: set[tuple[str, ...]] = set()
        for combo in itertools.product(*admission):
            clause = tuple(sorted(set(combo)))
            if clause not in seen:
                seen.add(clause)
                clauses.append(clause)
        # Drop any clause that is a strict superset of another (absorption law).
        minimal = [c for c in clauses if not any(set(other) < set(c) for other in clauses)]
        return [_intern_label(conn, [], list(c)) for c in minimal]
    # Fallback for very large DNF: common intersection if non-empty, else union any_of (never empty).
    common = set(admission[0])
    for alt in admission[1:]:
        common &= set(alt)
    if common:
        return [_intern_label(conn, sorted(common), [])]
    union_groups = sorted({g for alt in admission for g in alt})
    return [_intern_label(conn, [], union_groups)]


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
    text_pending: bool = False  # the text comes later, from the background reader
    notice: str = Field(default="", max_length=600)
    skip_known: bool = False  # if the room already has this exact file, return that one instead of adding a copy
    post_message: bool = True
    caption: str | None = Field(default=None, max_length=2000)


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
             and a.uploaded_by is not null and coalesce(f.state, 'ready') <> 'failed'
           order by a.created_at""",
        (space["space_id"], sha256s, _room_file_min_epoch(conn, space)),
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
            "select joined_epoch from space_member where space_id = %s and principal_id = %s", (space_id, principal_id)
        ).fetchone()

    @router.post("/v1/spaces/{space_id}/uploads", status_code=201)
    def register_upload(space_id: str, body: SpaceUploadIn, _=EdgeOrCoreCaller) -> dict:
        clean_name = _SAFE_NAME_RE.sub("_", body.name).strip(" .")[:180] or "upload"
        with db.tx() as conn:
            space = _space_fn(conn, space_id, for_update=False)
            if not _member(conn, space_id, body.uploaded_by):
                raise HTTPException(403, "not a member")
            label_ids = _division_upload_labels(conn, space)
            if label_ids:
                mine = viewer_permitted(conn, body.uploaded_by)
                if not label_set_readable(label_ids, mine):
                    raise HTTPException(403, "uploader lacks space label entitlements")
            from .artifacts_api import infer_mime_type, infer_render_mode

            sha = str(body.meta.get("raw_sha256") or "")
            if body.skip_known and sha:
                # Two copies of one file arriving together must not both be added.
                conn.execute("select pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"{space_id}:{sha}",))
                known = known_files(conn, space, body.uploaded_by, [sha]).get(sha)
                if known:
                    return {**known, "space_id": space_id, "already_here": True}
            artifact_id = new_id("art")
            epoch = int(space["current_epoch"])
            rmode = infer_render_mode(body.kind, clean_name)
            mime = infer_mime_type(rmode, clean_name)
            conn.execute("select set_config('conclave.actor', %s, true)", (body.uploaded_by,))
            conn.execute(
                """
                insert into artifact (
                    artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                    uploaded_by, page_count, meta, series_id, version, title, mime_type, content_sha256, render_mode
                )
                values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s, %s)
                """,
                (
                    artifact_id, space_id, epoch, label_ids, body.uri, body.kind, clean_name, body.size_bytes,
                    body.uploaded_by, body.page_count, json.dumps(body.meta), artifact_id, clean_name, mime, sha, rmode,
                ),
            )
            state = store_text(
                conn,
                {
                    "artifact_id": artifact_id, "space_id": space_id, "epoch": epoch, "label_ids": label_ids,
                    "kind": body.kind, "uploaded_by": body.uploaded_by,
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
                    "name": clean_name,
                    "title": clean_name,
                    "kind": body.kind,
                    "render_mode": rmode,
                    "mime_type": mime,
                    "size_bytes": body.size_bytes,
                    "page_count": body.page_count,
                    "chunk_count": len(body.chunks),
                    "meta": body.meta,
                }
                msg_body = {
                    "text": (body.caption or "").strip() or f"Shared {clean_name}",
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
                "name": clean_name,
                "title": clean_name,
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
            space = _space_fn(conn, space_id, for_update=False)
            if not _member(conn, space_id, body.viewer):
                raise HTTPException(404, "unknown space")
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
            space = _space_fn(conn, space_id, for_update=False)
            mem = _member(conn, space_id, viewer)
            if not mem:
                raise HTTPException(404, "unknown space")
            floor = int(mem["joined_epoch"]) if space["kind"] == "private" else 0
            if usable:
                floor = max(floor, _room_file_min_epoch(conn, space))
            readable = sorted(viewer_permitted(conn, viewer))
            seen = """
                from artifact a left join file_text f using (artifact_id)
                where a.space_id = %(space)s and a.uploaded_by is not null and a.inline_content is null
                  and a.epoch >= %(floor)s and a.label_ids <@ %(readable)s::int[]
            """
            args = {
                "space": space_id, "floor": floor, "readable": readable, "state": state, "limit": limit, "offset": offset,
                "q": f"%{_escape_ilike(q.strip()[:200].replace(chr(0), ''))}%",
            }  # fmt: skip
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
