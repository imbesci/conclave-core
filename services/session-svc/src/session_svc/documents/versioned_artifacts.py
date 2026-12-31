"""Shared versioned inline artifact helpers used by scenarios_api and diagrams_api.

Handles filename sanitization, plain-text search chunk indexing, common version metadata, visible-series queries,
optimistic version conflict responses, and atomic inline artifact insertion + chat card / live event publishing.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import own_rooms_scope
from session_svc.files.stored_files import MAX_CHUNK_CHARS, clean_name
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.acting_for import act_as


def safe_artifact_filename(title: str, default_stem: str, extension: str) -> str:
    stem = clean_name(title, default_stem)
    if stem.lower().endswith(extension.lower()):
        return stem
    return f"{stem[:150]}{extension}"


def write_text_chunks(conn, artifact_id: str, space_id: str, epoch: int, description: str) -> None:
    sections = [s.strip() for s in description.split("\n\n") if s.strip()]
    for ord_, sec in enumerate(sections[:60]):
        lines = sec.splitlines()
        heading = lines[0][:180] if len(lines) > 1 and not lines[0].startswith("- ") else ""
        conn.execute(
            """
            insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
            values (%s, %s, %s, %s, null, %s, %s, %s)
            """,
            (f"{artifact_id}#{ord_}", artifact_id, space_id, epoch, ord_, heading, sec[:MAX_CHUNK_CHARS]),
        )


def build_version_meta(
    *,
    sha: str,
    description: str,
    saved_by: str,
    saved_by_name: str,
    save_note: str = "",
    author_role: str | None = None,
    template_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "raw_sha256": sha,
        "interactive": True,
        "description": description,
        "saved_by": saved_by,
        "saved_by_name": saved_by_name,
    }
    if extra:
        meta.update(extra)
    if save_note.strip():
        meta["save_note"] = save_note.strip()[:500]
    if author_role:
        meta["author_role"] = author_role
    if template_id:
        meta["template_id"] = template_id
    return meta


def visible_series_rows(
    conn,
    *,
    space: dict[str, Any],
    min_ep: int,
    series_id: str,
    kind: str,
    mine: set[int],
) -> tuple[list[dict[str, Any]], set[str]]:
    eff_min = min_ep if space["kind"] == "private" else 0
    rows = conn.execute(
        """
        select artifact_id, series_id, version, parent_artifact_id, title, epoch, task_id, uploaded_by,
               meta, label_ids, created_at
        from artifact
        where space_id = %s and series_id = %s and kind = %s and epoch >= %s and deleted_at is null
        order by version desc, created_at desc
        """,
        (space["space_id"], series_id, kind, eff_min),
    ).fetchall()
    visible = [r for r in rows if label_set_readable(r["label_ids"], mine)]
    return visible, {r["artifact_id"] for r in visible}


MAX_PER_ROOM = 50


def latest_in_own_rooms(
    conn,
    *,
    viewer: str,
    kind: str,
    needle: str,
    limit: int,
    room_allowed: Callable[[str], bool] | None = None,
) -> list[dict[str, Any]]:
    """The latest readable version of every ``kind`` file in the open rooms ``viewer`` is in, newest first, in one query
    instead of one per room. The rules are those of each room's own list."""
    mine = own_rooms_scope(conn, viewer)
    denied: list[str] = []
    if room_allowed:
        rooms = conn.execute(
            """select m.space_id from space_member m join space s using (space_id)
               where m.principal_id = %s and s.archived_at is null
                 and exists (select 1 from artifact a where a.space_id = m.space_id and a.kind = %s and a.deleted_at is null)""",
            (viewer, kind),
        ).fetchall()
        denied = [r["space_id"] for r in rooms if not room_allowed(r["space_id"])]
    return conn.execute(
        """
        with version as (
          select a.artifact_id, a.series_id, a.version, a.title, a.uploaded_by, a.meta, a.created_at,
                 s.space_id, s.name as space_name, s.kind as space_kind,
                 s.created_by as space_created_by, s.division_id as space_division_id,
                 count(*) over series as version_count,
                 row_number() over (series order by a.version desc, a.created_at desc) as nth
          from space_member m
            join space s using (space_id)
            join artifact a on a.space_id = s.space_id
          where m.principal_id = %(viewer)s and s.archived_at is null and s.space_id <> all(%(denied)s)
            and a.kind = %(kind)s and a.deleted_at is null
            and (s.kind <> 'private' or a.epoch >= m.joined_epoch)
            and a.label_ids <@ %(labels)s::int[]
          window series as (partition by a.space_id, a.series_id)
        ), latest as (
          select *, row_number() over (partition by space_id order by created_at desc) as nth_in_room
          from version
          where nth = 1 and (%(needle)s = '' or strpos(lower(title), %(needle)s) > 0
                             or strpos(lower(coalesce(meta->>'description', '')), %(needle)s) > 0)
        )
        select l.*,
               (select coalesce(nullif(o.uploaded_by, ''), o.meta->>'saved_by')
                from artifact o
                where o.space_id = l.space_id and o.series_id = l.series_id and o.kind = %(kind)s
                order by o.version asc, o.created_at asc limit 1) as origin_creator
        from latest l
        where l.nth_in_room <= %(per_room)s
        order by l.created_at desc, l.artifact_id
        limit %(limit)s
        """,
        {
            "viewer": viewer,
            "denied": denied,
            "kind": kind,
            "labels": sorted(mine),
            "needle": needle.strip().lower(),
            "per_room": MAX_PER_ROOM,
            "limit": limit,
        },
    ).fetchall()


def conflict_409(
    conn,
    latest: dict[str, Any],
    *,
    id_field: str,
    lookup_principal: bool = False,
) -> HTTPException:
    meta = latest["meta"] if isinstance(latest["meta"], dict) else {}
    saved_by_name = str(meta.get("saved_by_name") or "").strip()
    if not saved_by_name:
        who_id = meta.get("saved_by") or latest["uploaded_by"]
        if lookup_principal and who_id:
            p_row = conn.execute(
                "select display_name from principal where principal_id = %s", (who_id,)
            ).fetchone()
            saved_by_name = (p_row["display_name"] if p_row else None) or str(who_id)
        else:
            saved_by_name = str(who_id or meta.get("author_role") or "Someone")
    latest_ver = int(latest["version"])
    created = latest["created_at"]
    saved_at = created.isoformat() if hasattr(created, "isoformat") else str(created or "")
    return HTTPException(
        409,
        {
            "code": "newer_version",
            "message": f"{saved_by_name} saved version {latest_ver} while you were editing.",
            "version": latest_ver,
            "saved_by": saved_by_name,
            "saved_at": saved_at,
            id_field: latest["artifact_id"],
        },
    )


def prepare_inline_json(doc: dict[str, Any], *, max_bytes: int, label: str) -> tuple[str, int, str]:
    raw_json = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    raw_bytes = raw_json.encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise HTTPException(400, f"{label} exceeds {max_bytes // 1000} KB size limit")
    return raw_json, len(raw_bytes), hashlib.sha256(raw_bytes).hexdigest()


def insert_inline_artifact_row(
    conn,
    *,
    artifact_id: str,
    space_id: str,
    epoch: int,
    task_id: str | None,
    uploaded_by: str | None,
    series_id: str,
    version: int,
    parent_id: str | None,
    kind: str,
    mime_type: str,
    title: str,
    name: str,
    size_bytes: int,
    sha: str,
    raw_json: str,
    label_ids: list[int],
    meta: dict[str, Any],
    actor_id: str,
    chunks_text: str,
) -> dict[str, Any]:
    uri = f"inline://{space_id}/e{epoch}/{artifact_id}"
    act_as(conn, actor_id)
    row = conn.execute(
        """
        insert into artifact (
            artifact_id, space_id, epoch, task_id, uploaded_by, series_id, version, parent_artifact_id,
            kind, render_mode, title, name, mime_type, size_bytes, content_sha256, inline_content,
            uri, label_ids, meta
        ) values (
            %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s::jsonb
        )
        returning *
        """,
        (
            artifact_id,
            space_id,
            epoch,
            task_id,
            uploaded_by,
            series_id,
            version,
            parent_id,
            kind,
            kind,
            title,
            name,
            mime_type,
            size_bytes,
            sha,
            raw_json,
            uri,
            label_ids,
            json.dumps(meta, separators=(",", ":")),
        ),
    ).fetchone()
    write_text_chunks(conn, artifact_id, space_id, epoch, chunks_text)
    return dict(row)


def post_artifact_card_message(
    conn,
    *,
    space_id: str,
    epoch: int,
    actor_id: str,
    text: str,
    card_ref: dict[str, Any],
    label_ids: list[int],
    thread_root_id: str | None,
) -> str:
    msg_id = new_id("msg")
    body = {"text": text, "attachments": [card_ref]}
    conn.execute(
        """
        insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
        values (%s, %s, %s, %s, 'chat', %s::jsonb, %s, %s)
        """,
        (msg_id, space_id, epoch, actor_id, json.dumps(body), label_ids, thread_root_id),
    )
    hub.publish_space_event(
        space_id,
        "message",
        epoch=epoch,
        thread_root_id=thread_root_id,
        vis_epoch=epoch,
        vis_labels=label_ids,
        conn=conn,
    )
    return msg_id
