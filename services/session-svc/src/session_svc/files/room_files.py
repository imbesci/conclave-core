"""How agents list, search and read the files in a room.

Every search and read is checked against the task's own epoch and labels, and recorded in ``read_log`` with
``server = 'room_files'`` so a person can open the exact passage later. File content is untrusted: recording the read is
what marks the task as having seen untrusted data. A task whose epoch ended is refused.
"""

from __future__ import annotations

import json
import re
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.text.storage import MAX_PAGES, MAX_SECTIONS, text_status
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.files.uploads.router import _escape_ilike
from session_svc.governance.content_guard.admission import _intern_label
from session_svc.spaces.epochs import epoch_info

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)
MAX_READ_SECTIONS = 40
MAX_FILES_IN_CONTEXT = 40


class RoomFileSearchIn(BaseModel):
    query: str = Field(default="", max_length=500)
    artifact_id: str | None = Field(default=None, max_length=120)
    k: int = Field(default=8, ge=1, le=20)


class RoomFileReadIn(BaseModel):
    artifact_id: str = Field(min_length=1, max_length=120)
    page: int | None = Field(default=None, ge=1, le=MAX_PAGES)
    to_page: int | None = Field(default=None, ge=1, le=MAX_PAGES)
    sheet: str | None = Field(default=None, max_length=200)
    from_section: int | None = Field(default=None, ge=0, le=MAX_SECTIONS)


def _only_file(conn, task: dict) -> str | None:
    """A review grid's run answers questions about one file, and may not read any other."""
    if task["purpose"] != "grid.row":
        return None
    row = conn.execute(
        "select r.artifact_id from grid_run g join grid_row r using (row_id) where g.run_id = %s",
        (task["purpose_ref"],),
    ).fetchone()
    return row["artifact_id"] if row else ""


def log_reads(conn, task: dict, server: str, reads: list[tuple[str, list[int], dict[str, Any]]]) -> None:
    """Record ``(object_ref, label_ids, evidence)`` reads, once each per task, so a retried call adds nothing.

    The evidence goes with the first label; the others get their own row, because the flow check counts labels.
    """
    refs: list[str] = []
    labels: list[int] = []
    evidence: list[str] = []
    empty: int | None = None
    for ref, label_ids, ev in reads:
        if not label_ids:
            empty = _intern_label(conn, [], []) if empty is None else empty
        for i, lid in enumerate(label_ids or [empty]):
            refs.append(ref)
            labels.append(int(lid))
            evidence.append(json.dumps(ev) if i == 0 else "{}")
    if refs:
        conn.execute(
            """
            insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
            select %s, %s, n.label_id, %s, n.object_ref, n.evidence::jsonb
            from unnest(%s::text[], %s::int[], %s::text[]) with ordinality as n (object_ref, label_id, evidence, i)
            where not exists (
              select 1 from read_log l
              where l.root_task_id = %s and l.task_id = %s and l.server = %s and l.object_ref = n.object_ref
                and l.label_id = n.label_id)
            order by n.i
            """,
            (
                task["task_id"],
                task["root_task_id"],
                server,
                refs,
                labels,
                evidence,
                task["root_task_id"],
                task["task_id"],
                server,
            ),
        )


def _passage(art: dict, chunk: dict) -> tuple[str, list[int], dict[str, Any]]:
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
    return chunk["chunk_id"], list(art["label_ids"] or []), ev


def active_task(conn, task_id: str) -> tuple[dict, dict, int, set[int]]:
    """The running task, its space, the oldest epoch it may read here, and the labels it may read. 409 if it is stale."""
    from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    if expire_wall_crossings(conn, space_id=task["space_id"]):
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    if not space:
        raise HTTPException(404, "unknown space")
    info = epoch_info(conn, space["space_id"], task["epoch"])
    if (
        task["status"] != "running"
        or task["epoch"] != space["current_epoch"]
        or not info
        or info["end_reason"] == "revocation"
    ):
        raise HTTPException(409, "task is no longer active in the current epoch")
    permitted = set(info["permitted_label_ids"])
    return task, space, _room_file_min_epoch(conn, space), permitted


def build_room_files_router(db) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/room-files/search")
    def search_room_files(task_id: str, body: RoomFileSearchIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_epoch, permitted = active_task(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "room_files.search")
            if blocked is not None:
                raise HTTPException(403, blocked)
            from session_svc.features.evaluation import is_feature_enabled

            allow_scenario_files = is_feature_enabled(
                conn, "calculators", task["requested_by"], space_id=space["space_id"]
            )
            scenario_clause = "" if allow_scenario_files else "and a.kind <> 'scenario'"
            q = body.query.replace("\x00", "").strip()
            only = _only_file(conn, task)
            args: dict[str, Any] = {
                "space": space["space_id"],
                "low": min_epoch,
                "high": task["epoch"],
                "permitted": sorted(permitted),
                "art": only if only is not None else body.artifact_id,
                "q": q,
                "k": body.k,
                "like": f"%{_escape_ilike(q)}%",
                "any": " | ".join([t for t in re.findall(r"[A-Za-z0-9]+", q) if len(t) >= 2][:12]),
            }
            base = f"""
                select c.chunk_id, c.artifact_id, c.page, c.ord, c.heading, c.text,
                       a.name, a.kind, a.label_ids, a.uploaded_by, {{rank}} as rank
                from space_file_chunk c join artifact a on a.artifact_id = c.artifact_id
                where c.space_id = %(space)s and c.epoch >= %(low)s and c.epoch <= %(high)s
                  and a.deleted_at is null
                  and a.classification_state = 'ready'
                  and a.label_ids <@ %(permitted)s::int[]
                  {scenario_clause}
                  and (%(art)s::text is null or c.artifact_id = %(art)s) {{where}}
                order by rank desc, a.created_at desc, c.ord asc limit %(k)s
            """
            rows: list[dict] = []
            if not q:
                rows = conn.execute(base.format(rank="0.0", where=""), args).fetchall()
            else:
                if args["any"]:
                    rows = conn.execute(
                        base.format(
                            rank="""(ts_rank_cd(c.tsv, plainto_tsquery('english', %(q)s)) * 2.0
                                     + ts_rank_cd(c.tsv, to_tsquery('english', %(any)s)))""",
                            where="and c.tsv @@ to_tsquery('english', %(any)s)",
                        ),
                        args,
                    ).fetchall()
                if len(rows) < body.k:
                    have = {r["chunk_id"] for r in rows}
                    more = conn.execute(
                        base.format(
                            rank="case when a.name ilike %(like)s escape '\\' then 1.0 else 0.0 end",
                            where="and (c.text ilike %(like)s escape '\\' or a.name ilike %(like)s escape '\\')",
                        ),
                        {**args, "k": body.k * 2},
                    ).fetchall()
                    rows += [r for r in more if r["chunk_id"] not in have][: body.k - len(rows)]
            log_reads(conn, task, "room_files", [_passage(r, r) for r in rows])
            items: list[dict[str, Any]] = []
            for r in rows:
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
            out: dict[str, Any] = {"items": items}
            if args["art"]:
                visible_art = bool(items) or bool(
                    conn.execute(
                        f"""
                        select 1 from artifact a
                        where a.artifact_id = %s and a.space_id = %s and a.epoch >= %s and a.epoch <= %s
                          and a.deleted_at is null
                          and (a.classification_state = 'ready' or a.uploaded_by = %s)
                          and a.label_ids <@ %s::int[]
                          {scenario_clause}
                        """,
                        (
                            args["art"],
                            space["space_id"],
                            min_epoch,
                            task["epoch"],
                            task["requested_by"],
                            sorted(permitted),
                        ),
                    ).fetchone()
                )
                if visible_art:
                    status = text_status(conn, args["art"])
                    if items or status["state"] in ("waiting", "reading"):
                        out["text_state"], out["notice"] = status["state"], status["notice"]
            return out

    @router.post("/v1/tasks/{task_id}/room-files/read")
    def read_room_file(task_id: str, body: RoomFileReadIn, _=AgentsOrCoreCaller) -> dict:
        """Up to 40 sections: from a page, a page range, a sheet, or on from where the last read stopped."""
        with db.tx() as conn:
            task, space, min_epoch, permitted = active_task(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "room_files.read")
            if blocked is not None:
                raise HTTPException(403, blocked)
            only = _only_file(conn, task)
            art = conn.execute(
                """
                select * from artifact
                where artifact_id = %s and space_id = %s and epoch >= %s and epoch <= %s
                  and deleted_at is null and classification_state = 'ready'
                """,
                (body.artifact_id, space["space_id"], min_epoch, task["epoch"]),
            ).fetchone()
            if (
                not art
                or not label_set_readable(art["label_ids"], permitted)
                or (only is not None and art["artifact_id"] != only)
            ):
                raise HTTPException(404, "no such file in room")
            if art["kind"] == "scenario":
                from session_svc.features.evaluation import is_feature_enabled

                if not is_feature_enabled(
                    conn, "calculators", task["requested_by"], space_id=space["space_id"]
                ):
                    raise HTTPException(404, "no such file in room")
            last_page = max(body.page, body.to_page or body.page) if body.page is not None else None
            sheet = _escape_ilike(body.sheet.strip().replace("\x00", "")) if body.sheet else None
            chunks = conn.execute(
                """
                select chunk_id, page, ord, heading, text from space_file_chunk
                where artifact_id = %(art)s and ord >= %(from)s
                  and (%(page)s::int is null or page between %(page)s and %(last)s)
                  and (%(sheet)s::text is null or heading ilike %(sheet)s escape '\\')
                order by ord limit %(limit)s
                """,
                {
                    "art": art["artifact_id"],
                    "from": body.from_section or 0,
                    "page": body.page,
                    "last": last_page,
                    "sheet": f"Sheet: {sheet}%" if sheet else None,
                    "limit": MAX_READ_SECTIONS + 1,
                },
            ).fetchall()
            more, chunks = len(chunks) > MAX_READ_SECTIONS, chunks[:MAX_READ_SECTIONS]
            log_reads(
                conn,
                task,
                "room_files",
                [_passage(art, ch) for ch in chunks]
                or [
                    (
                        art["artifact_id"],
                        list(art["label_ids"] or []),
                        {"kind": "artifact", "title": art.get("title") or art["name"]},
                    )
                ],
            )
            status = text_status(conn, art["artifact_id"])
            return {
                "artifact_id": art["artifact_id"],
                "name": art["name"],
                "kind": art["kind"],
                "page_count": art.get("page_count"),
                "meta": art.get("meta") or {},
                "text_state": status["state"],
                "error": status["error"],
                "notice": status["notice"],
                "total_sections": status["sections"] or len(chunks),
                "next_section": chunks[-1]["ord"] + 1 if more else None,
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
            task, space, min_epoch, permitted = active_task(conn, task_id)
            if (
                check_tool_policy_allowed(
                    conn, task, space, "room_files.search", enforce_promoted_approval=False
                )
                is not None
                and check_tool_policy_allowed(
                    conn, task, space, "room_files.read", enforce_promoted_approval=False
                )
                is not None
            ):
                return []
            rows = conn.execute(
                """
                select a.artifact_id, a.name, a.kind, a.size_bytes, a.page_count, a.uploaded_by, a.meta,
                       coalesce(f.state, 'ready') as text_state, coalesce(f.notice, '') as notice
                from artifact a left join file_text f using (artifact_id)
                where a.space_id = %(space)s and a.uploaded_by is not null and a.kind <> 'scenario'
                  and a.deleted_at is null
                  and a.classification_state = 'ready'
                  and a.epoch >= %(low)s and a.epoch <= %(high)s
                  and a.label_ids <@ %(permitted)s::int[]
                  and (%(only)s::text is null or a.artifact_id = %(only)s)
                order by a.created_at desc
                limit %(limit)s
                """,
                {
                    "space": space["space_id"],
                    "low": min_epoch,
                    "high": task["epoch"],
                    "permitted": sorted(permitted),
                    "only": _only_file(conn, task),
                    "limit": MAX_FILES_IN_CONTEXT,
                },
            ).fetchall()
            return [{**r, "meta": r["meta"] or {}} for r in rows]

    return router
