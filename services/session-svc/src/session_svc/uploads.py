"""In-room file uploads, safe chunk storage, preview, and epoch-checked room file search/read for agents.

Security invariants:
* Only an active member of ``space_id`` may upload files to it.
* Private-room uploads carry ``space.current_epoch`` and ``label_ids = []``; newcomers joining at a later epoch
  never see pre-join files (enforced on list, download, preview, AND agent room_files search/read via
  ``artifact.epoch >= max(joined_epoch)`` across all current private-room members).
* Division-space uploads automatically intern the division's declared admission label(s) so files uploaded to a
  division space carry that division's label on taint/flow-check/share.
* Every agent search/read of an uploaded room file logs structured Click-to-Verify evidence in ``read_log`` with
  ``server = 'room_files'``, marks ``task.read_untrusted = true`` (untrusted user content), and refuses stale/revoked
  task epochs fail-closed.
"""

from __future__ import annotations

import itertools
import json
import re
from typing import Any

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_api import check_tool_policy_allowed
from .epochs import epoch_info
from .live import hub

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


def _scope_allows(scope: list[str] | None, tool: str) -> bool:
    for pattern in scope or []:
        if pattern == tool:
            return True
        if pattern.endswith(".*") and tool.startswith(pattern[:-1]):
            return True
    return False

MAX_CHUNKS_PER_UPLOAD = 250
MAX_CHUNK_CHARS = 8_000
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


class UploadChunkIn(BaseModel):
    page: int | None = Field(default=None, ge=1, le=5000)
    ord: int = Field(ge=0, le=5000)
    heading: str = Field(default="", max_length=240)
    text: str = Field(min_length=1, max_length=MAX_CHUNK_CHARS)


class SpaceUploadIn(BaseModel):
    uploaded_by: str = Field(min_length=1, max_length=120)
    uri: str = Field(min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(min_length=1, max_length=40)
    size_bytes: int = Field(ge=0, le=50 * 1024 * 1024)
    page_count: int | None = Field(default=None, ge=0, le=5000)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[UploadChunkIn] = Field(default_factory=list, max_length=MAX_CHUNKS_PER_UPLOAD)
    post_message: bool = True
    caption: str | None = Field(default=None, max_length=2000)


class RoomFileSearchIn(BaseModel):
    query: str = Field(default="", max_length=500)
    artifact_id: str | None = Field(default=None, max_length=120)
    k: int = Field(default=8, ge=1, le=20)


class RoomFileReadIn(BaseModel):
    artifact_id: str = Field(min_length=1, max_length=120)
    page: int | None = Field(default=None, ge=1, le=5000)


def build_uploads_router(db, _space_fn) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/uploads", status_code=201)
    def register_upload(space_id: str, body: SpaceUploadIn, _=EdgeOrCoreCaller) -> dict:
        clean_name = _SAFE_NAME_RE.sub("_", body.name).strip(" .")[:180] or "upload"
        with db.tx() as conn:
            space = _space_fn(conn, space_id, for_update=False)
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, body.uploaded_by),
            ).fetchone()
            if not mem:
                raise HTTPException(403, "not a member")
            label_ids = _division_upload_labels(conn, space)
            if label_ids:
                mine = viewer_permitted(conn, body.uploaded_by)
                if not label_set_readable(label_ids, mine):
                    raise HTTPException(403, "uploader lacks space label entitlements")
            from .artifacts_api import infer_mime_type, infer_render_mode

            artifact_id = new_id("art")
            epoch = int(space["current_epoch"])
            rmode = infer_render_mode(body.kind, clean_name)
            mime = infer_mime_type(rmode, clean_name)
            sha = str(body.meta.get("raw_sha256") or "")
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
                    artifact_id,
                    space_id,
                    epoch,
                    label_ids,
                    body.uri,
                    body.kind,
                    clean_name,
                    body.size_bytes,
                    body.uploaded_by,
                    body.page_count,
                    json.dumps(body.meta),
                    artifact_id,
                    clean_name,
                    mime,
                    sha,
                    rmode,
                ),
            )
            for idx, ch in enumerate(body.chunks[:MAX_CHUNKS_PER_UPLOAD]):
                conn.execute(
                    """
                    insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
                    values (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        f"{artifact_id}#{idx}",
                        artifact_id,
                        space_id,
                        epoch,
                        ch.page,
                        idx,
                        ch.heading[:240],
                        ch.text[:MAX_CHUNK_CHARS],
                    ),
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
                "meta": body.meta,
                "label_ids": label_ids,
                "uploaded_by": body.uploaded_by,
                "message_id": message_id,
            }

    @router.get("/v1/spaces/{space_id}/uploads/{artifact_id}")
    def get_upload_preview(
        space_id: str,
        artifact_id: str,
        viewer: str,
        page: int | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        with db.tx() as conn:
            space = _space_fn(conn, space_id, for_update=False)
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            if not mem:
                raise HTTPException(404, "unknown artifact")
            art = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s",
                (artifact_id, space_id),
            ).fetchone()
            if not art:
                raise HTTPException(404, "unknown artifact")
            if space["kind"] == "private" and art["epoch"] < mem["joined_epoch"]:
                raise HTTPException(404, "unknown artifact")
            if not label_set_readable(art["label_ids"], viewer_permitted(conn, viewer)):
                raise HTTPException(404, "unknown artifact")
            if page is not None and page >= 1:
                first_row = conn.execute(
                    """
                    select min(ord) as min_ord from space_file_chunk
                    where artifact_id = %s and page >= %s
                    """,
                    (artifact_id, page),
                ).fetchone()
                start_ord = max(0, int(first_row["min_ord"]) - 2) if (first_row and first_row["min_ord"] is not None) else 0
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
            else:
                chunks = conn.execute(
                    """
                    select chunk_id, page, ord, heading, text
                    from space_file_chunk
                    where artifact_id = %s
                    order by ord
                    limit 80
                    """,
                    (artifact_id,),
                ).fetchall()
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
                "chunks": chunks,
            }

    def _active_task_and_room(conn, task_id: str) -> tuple[dict, dict, int, set[int]]:
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        space = _space_fn(conn, task["space_id"], for_update=False)
        info = epoch_info(conn, space["space_id"], task["epoch"])
        if (
            task["status"] != "running"
            or task["epoch"] != space["current_epoch"]
            or (info and info["end_reason"] == "revocation")
        ):
            raise HTTPException(409, "task is no longer active in the current epoch")
        permitted = set(info["permitted_label_ids"]) if info else set()
        min_epoch = _room_file_min_epoch(conn, space)
        return task, space, min_epoch, permitted

    def _log_room_file_read(conn, task: dict, art: dict, chunk: dict) -> None:
        lbl = int(art["label_ids"][0]) if art["label_ids"] else _intern_label(conn, [], [])
        ev = {
            "kind": "passage",
            "doc_id": art["artifact_id"],
            "artifact_id": art["artifact_id"],
            "chunk_id": chunk["chunk_id"],
            "title": art["name"],
            "passage": chunk["ord"],
            "text": chunk["text"][:4000],
            "uploaded_by": art.get("uploaded_by"),
        }
        if chunk.get("page") is not None:
            ev["page"] = chunk["page"]
        if chunk.get("heading"):
            ev["heading"] = chunk["heading"]
        # Deduplicate read_log rows per (task_id, label_id, server, object_ref) so replay-safe retries don't duplicate citations (L7).
        existing = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'room_files' and object_ref = %s
            limit 1
            """,
            (task["task_id"], lbl, chunk["chunk_id"]),
        ).fetchone()
        if not existing:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'room_files', %s, %s)
                """,
                (task["task_id"], task["root_task_id"], lbl, chunk["chunk_id"], json.dumps(ev)),
            )
        # Also attach any additional division labels on the artifact (inserting into read_log automatically marks
        # the task tree's untrusted_data_read = True in label_set()).
        for extra_lbl in art["label_ids"][1:]:
            exists_extra = conn.execute(
                """
                select 1 from read_log
                where task_id = %s and label_id = %s and server = 'room_files' and object_ref = %s
                limit 1
                """,
                (task["task_id"], int(extra_lbl), chunk["chunk_id"]),
            ).fetchone()
            if not exists_extra:
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'room_files', %s, '{}')
                    """,
                    (task["task_id"], task["root_task_id"], int(extra_lbl), chunk["chunk_id"]),
                )

    @router.post("/v1/tasks/{task_id}/room-files/search")
    def search_room_files(task_id: str, body: RoomFileSearchIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_epoch, permitted = _active_task_and_room(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "room_files.search")
            if blocked is not None:
                raise HTTPException(403, blocked)
            q = body.query.strip()
            params: list[Any] = [space["space_id"], min_epoch, task["epoch"]]
            art_filter = ""
            if body.artifact_id:
                art_filter = "and a.artifact_id = %s"
                params.append(body.artifact_id)
            if q:
                # Never pass raw user input to to_tsquery() (M2): only add the OR to_tsquery branch when safe
                # alphanumeric terms exist; escape ILIKE wildcards so '%'/'_'/'\\' match literally.
                terms = [t for t in re.findall(r"[A-Za-z0-9]+", q) if len(t) >= 2][:12]
                ilike_pat = f"%{_escape_ilike(q)}%"
                if terms:
                    or_tsq = " | ".join(terms)
                    rows = conn.execute(
                        f"""
                        select c.chunk_id, c.artifact_id, c.page, c.ord, c.heading, c.text,
                               a.name, a.kind, a.label_ids, a.uploaded_by, a.page_count,
                               (
                                 ts_rank_cd(c.tsv, plainto_tsquery('english', %s)) * 2.0
                                 + ts_rank_cd(c.tsv, to_tsquery('english', %s))
                               ) as rank
                        from space_file_chunk c
                        join artifact a on a.artifact_id = c.artifact_id
                        where c.space_id = %s and c.epoch >= %s and c.epoch <= %s {art_filter}
                          and (
                            c.tsv @@ plainto_tsquery('english', %s)
                            or c.tsv @@ to_tsquery('english', %s)
                            or c.text ilike %s escape '\\'
                            or a.name ilike %s escape '\\'
                          )
                        order by rank desc, a.created_at desc, c.ord asc
                        limit %s
                        """,
                        [q, or_tsq, *params, q, or_tsq, ilike_pat, ilike_pat, body.k * 2],
                    ).fetchall()
                else:
                    rows = conn.execute(
                        f"""
                        select c.chunk_id, c.artifact_id, c.page, c.ord, c.heading, c.text,
                               a.name, a.kind, a.label_ids, a.uploaded_by, a.page_count,
                               ts_rank_cd(c.tsv, plainto_tsquery('english', %s)) as rank
                        from space_file_chunk c
                        join artifact a on a.artifact_id = c.artifact_id
                        where c.space_id = %s and c.epoch >= %s and c.epoch <= %s {art_filter}
                          and (
                            c.tsv @@ plainto_tsquery('english', %s)
                            or c.text ilike %s escape '\\'
                            or a.name ilike %s escape '\\'
                          )
                        order by rank desc, a.created_at desc, c.ord asc
                        limit %s
                        """,
                        [q, *params, q, ilike_pat, ilike_pat, body.k * 2],
                    ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    select c.chunk_id, c.artifact_id, c.page, c.ord, c.heading, c.text,
                           a.name, a.kind, a.label_ids, a.uploaded_by, a.page_count,
                           0.0 as rank
                    from space_file_chunk c
                    join artifact a on a.artifact_id = c.artifact_id
                    where c.space_id = %s and c.epoch >= %s and c.epoch <= %s {art_filter}
                    order by a.created_at desc, c.ord asc
                    limit %s
                    """,
                    [*params, body.k * 2],
                ).fetchall()
            items: list[dict[str, Any]] = []
            for r in rows:
                if not label_set_readable(r["label_ids"], permitted):
                    continue
                _log_room_file_read(conn, task, r, r)
                item: dict[str, Any] = {
                    "id": r["chunk_id"],
                    "artifact_id": r["artifact_id"],
                    "title": r["name"],
                    "kind": r["kind"],
                    "passage": r["ord"],
                    "text": r["text"],
                }
                if r["page"] is not None:
                    item["page"] = r["page"]
                if r["heading"]:
                    item["heading"] = r["heading"]
                items.append(item)
                if len(items) >= body.k:
                    break
            return {"items": items}

    @router.post("/v1/tasks/{task_id}/room-files/read")
    def read_room_file(task_id: str, body: RoomFileReadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_epoch, permitted = _active_task_and_room(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "room_files.read")
            if blocked is not None:
                raise HTTPException(403, blocked)
            art = conn.execute(
                """
                select * from artifact
                where artifact_id = %s and space_id = %s and epoch >= %s and epoch <= %s
                """,
                (body.artifact_id, space["space_id"], min_epoch, task["epoch"]),
            ).fetchone()
            if not art or not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(404, "no such file in room")
            if body.page is not None:
                chunks = conn.execute(
                    "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s and page = %s order by ord limit 40",
                    (art["artifact_id"], body.page),
                ).fetchall()
            else:
                chunks = conn.execute(
                    "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord limit 40",
                    (art["artifact_id"],),
                ).fetchall()
            for ch in chunks:
                _log_room_file_read(conn, task, art, ch)
            # HIGH 6: Always record read_log taint for the artifact itself even when chunks == []
            # (e.g. inline chart/markdown/html artifacts whose title/meta are returned here), preventing label laundering!
            if not chunks:
                lids = list(art["label_ids"] or [])
                if not lids:
                    from conclave_labels import Label
                    from conclave_policy import intern_label

                    lids = [int(intern_label(conn, Label.of([], [])))]
                for idx, lid in enumerate(lids):
                    conn.execute(
                        """
                        insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                        values (%s, %s, %s, 'room_files', %s, %s)
                        """,
                        (
                            task["task_id"],
                            task["root_task_id"],
                            int(lid),
                            art["artifact_id"],
                            json.dumps({"kind": "artifact", "title": art.get("title") or art["name"]})
                            if idx == 0
                            else "{}",
                        ),
                    )
            return {
                "artifact_id": art["artifact_id"],
                "name": art["name"],
                "kind": art["kind"],
                "page_count": art.get("page_count"),
                "meta": art.get("meta") or {},
                "chunks": [
                    {
                        "id": ch["chunk_id"],
                        "page": ch["page"],
                        "ord": ch["ord"],
                        "heading": ch["heading"],
                        "text": ch["text"],
                    }
                    for ch in chunks
                ],
            }

    @router.get("/v1/tasks/{task_id}/room-files")
    def list_task_room_files(task_id: str, _=AgentsOrCoreCaller) -> list[dict]:
        """List uploaded files visible to this task's current epoch (metadata only, for prompt context)."""
        with db.tx() as conn:
            task, space, min_epoch, permitted = _active_task_and_room(conn, task_id)
            if (
                check_tool_policy_allowed(conn, task, space, "room_files.search") is not None
                and check_tool_policy_allowed(conn, task, space, "room_files.read") is not None
            ):
                return []
            rows = conn.execute(
                """
                select artifact_id, name, kind, size_bytes, page_count, uploaded_by, meta, label_ids, created_at
                from artifact
                where space_id = %s and uploaded_by is not null and epoch >= %s and epoch <= %s
                order by created_at desc
                limit 30
                """,
                (space["space_id"], min_epoch, task["epoch"]),
            ).fetchall()
            return [
                {
                    "artifact_id": r["artifact_id"],
                    "name": r["name"],
                    "kind": r["kind"],
                    "size_bytes": r["size_bytes"],
                    "page_count": r.get("page_count"),
                    "uploaded_by": r.get("uploaded_by"),
                    "meta": r.get("meta") or {},
                }
                for r in rows
                if label_set_readable(r["label_ids"], permitted)
            ]

    return router
