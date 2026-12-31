from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.spaces.membership.task_context import _context_label_set

_ALLOWED_CITATION_SERVERS = frozenset(
    {"store1", "docs", "room_files", "memory", "crm", "sandbox", "artifacts", "grids", "conclave"}
)


def _validate_citation_params(server: str, object_ref: str) -> tuple[str, str]:
    srv = (server or "").strip()
    ref = (object_ref or "").strip()
    if srv not in _ALLOWED_CITATION_SERVERS:
        raise HTTPException(400, "unsupported citation server")
    if (
        not ref
        or len(ref) > 256
        or ref in (".", "..")
        or ".." in ref.split("/")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in ref)
    ):
        raise HTTPException(400, "invalid citation object_ref")
    return srv, ref


def _load_evidence_rows(
    srv, ref, conn, root_task_id: str | None, msg_label_ids: list[int] | None, mine, allow_comp_override
):
    if msg_label_ids is not None and not allow_comp_override and not label_set_readable(msg_label_ids, mine):
        raise HTTPException(404, "citation not found")

    rows = conn.execute(
        """
            select id, task_id, label_id, server, object_ref, evidence, read_at
            from read_log
            where root_task_id = %s and server = %s and object_ref = %s
            order by (evidence <> '{}'::jsonb) desc, read_at desc
            """,
        (root_task_id, srv, ref),
    ).fetchall()
    if not rows:
        raise HTTPException(404, "citation not found")

    required_labels = {r["label_id"] for r in rows}
    if srv == "sandbox":
        required_labels |= set(_context_label_set(conn, {"root_task_id": root_task_id}))
    if not allow_comp_override and not label_set_readable(sorted(required_labels), mine):
        raise HTTPException(404, "citation not found")

    evidence: dict[str, Any] = {}
    for r in rows:
        ev = r.get("evidence")
        if isinstance(ev, dict) and ev:
            evidence = dict(ev)
            break
    return rows, evidence


def _collect_referenced_items(srv, ref, conn, evidence: dict[str, Any]):
    _IN_ROOM_SERVERS = frozenset(
        {
            "room_files",
            "memory",
            "grids",
            "conclave",
            "history",
            "artifacts",
            "diagrams",
            "scenarios",
            "monitors",
        }
    )
    base_ref = (ref or "").split("#", 1)[0].split(":", 1)[0].strip()
    referenced_art_ids: set[str] = set()
    referenced_chunk_ids: set[str] = set()
    referenced_mem_ids: set[str] = set()
    referenced_msg_ids: set[str] = set()
    referenced_grid_ids: set[str] = set()
    referenced_mon_ids: set[str] = set()

    if srv in ("room_files", "artifacts", "diagrams", "scenarios") and base_ref:
        if base_ref.startswith("chk_"):
            referenced_chunk_ids.add(base_ref)
        else:
            referenced_art_ids.add(base_ref)
    elif srv in _IN_ROOM_SERVERS and base_ref.startswith("art_"):
        referenced_art_ids.add(base_ref)
    elif srv in _IN_ROOM_SERVERS and base_ref.startswith("chk_"):
        referenced_chunk_ids.add(base_ref)
    if (srv == "memory" and base_ref) or (srv in _IN_ROOM_SERVERS and base_ref.startswith("mem_")):
        referenced_mem_ids.add(base_ref)
    if (srv == "grids" and base_ref) or (srv in _IN_ROOM_SERVERS and base_ref.startswith("grd_")):
        referenced_grid_ids.add(base_ref)
    if srv in _IN_ROOM_SERVERS and base_ref.startswith("msg_"):
        referenced_msg_ids.add(base_ref)
    if srv in _IN_ROOM_SERVERS and base_ref.startswith("mon_"):
        referenced_mon_ids.add(base_ref)

    ev_buckets: list[tuple[str, set[str]]] = [
        ("artifact_id", referenced_art_ids),
        ("memory_id", referenced_mem_ids),
        ("message_id", referenced_msg_ids),
        ("grid_id", referenced_grid_ids),
        ("monitor_id", referenced_mon_ids),
    ]
    if srv in _IN_ROOM_SERVERS:
        ev_buckets.append(("chunk_id", referenced_chunk_ids))
    for key, bucket in ev_buckets:
        val = evidence.get(key)
        if isinstance(val, str) and val.strip():
            bucket.add(val.strip())

    if srv in ("conclave", "history"):
        for part in (ref or "").replace(":", " ").replace("/", " ").replace("#", " ").split():
            if part.startswith("art_"):
                referenced_art_ids.add(part)
            elif part.startswith("chk_"):
                referenced_chunk_ids.add(part)
            elif part.startswith("mem_"):
                referenced_mem_ids.add(part)
            elif part.startswith("msg_"):
                referenced_msg_ids.add(part)
            elif part.startswith("grd_"):
                referenced_grid_ids.add(part)
            elif part.startswith("mon_"):
                referenced_mon_ids.add(part)

    if referenced_chunk_ids:
        chk_rows = conn.execute(
            "select chunk_id, artifact_id from space_file_chunk where chunk_id = any(%s)",
            (sorted(referenced_chunk_ids),),
        ).fetchall()
        by_cid = {c["chunk_id"]: c["artifact_id"] for c in chk_rows}
        for cid in referenced_chunk_ids:
            if cid not in by_cid:
                raise HTTPException(404, "citation not found")
            referenced_art_ids.add(by_cid[cid])
    return referenced_art_ids, referenced_mem_ids, referenced_msg_ids, referenced_grid_ids, referenced_mon_ids


def _hide_removed_evidence(
    viewer: str,
    srv,
    ref,
    conn,
    mine,
    evidence: dict[str, Any],
    src_space_id,
    src_space,
    src_min_epoch,
    referenced_art_ids: set[str],
    referenced_mem_ids: set[str],
) -> dict[str, Any]:
    if referenced_art_ids:
        src_arts = conn.execute(
            """select artifact_id, epoch, label_ids, deleted_at, classification_state, uploaded_by
                       from artifact where artifact_id = any(%s) and space_id = %s""",
            (sorted(referenced_art_ids), src_space_id),
        ).fetchall()
        by_aid = {a["artifact_id"]: a for a in src_arts}
        for aid in referenced_art_ids:
            a = by_aid.get(aid)
            if not a or a.get("deleted_at") is not None:
                raise HTTPException(404, "citation not found")
            if (a.get("classification_state") or "ready") != "ready" and a.get("uploaded_by") != viewer:
                raise HTTPException(404, "citation not found")
            if int(a["epoch"]) < src_min_epoch or not label_set_readable(a["label_ids"], mine):
                raise HTTPException(404, "citation not found")

    if referenced_mem_ids:
        from session_svc.memory.reading_rights import can_viewer_read_memory

        priv_owner = evidence.get("private_to_owner")
        if priv_owner and priv_owner != viewer:
            raise HTTPException(404, "citation not found")
        src_mems = conn.execute(
            "select * from memory where memory_id = any(%s)",
            (sorted(referenced_mem_ids),),
        ).fetchall()
        by_mid = {m["memory_id"]: dict(m) for m in src_mems}
        for mid in referenced_mem_ids:
            m = by_mid.get(mid)
            if not m or not can_viewer_read_memory(
                conn, m, viewer, space=src_space, min_epoch=src_min_epoch, mine=mine
            ):
                raise HTTPException(404, "citation not found")
        if srv == "memory" and ref in by_mid:
            lm = by_mid[ref]
            hyd_title = lm.get("title") or ""
            hyd_body = lm.get("body") or ""
            hyd_auth = lm.get("authority") or evidence.get("authority") or "data"
            hyd_scope = lm.get("scope") or evidence.get("scope") or "space"
            if evidence.get("scope") == "shared" and lm.get("owner_id") != viewer:
                sh_row = conn.execute(
                    """select accepted_title, accepted_body, accepted_authority
                               from memory_share
                               where memory_id = %s and recipient_id = %s
                                 and status in ('accepted', 'muted')
                                 and accepted_body is not null
                               limit 1""",
                    (lm["memory_id"], viewer),
                ).fetchone()
                if sh_row and sh_row.get("accepted_body") is not None:
                    hyd_title = sh_row.get("accepted_title") or hyd_title
                    hyd_body = sh_row["accepted_body"]
                    hyd_auth = sh_row.get("accepted_authority") or hyd_auth
                    hyd_scope = "shared"
            evidence = {
                **evidence,
                "memory_id": lm["memory_id"],
                "scope": hyd_scope,
                "kind": lm.get("kind") or evidence.get("kind") or "reference",
                "authority": hyd_auth,
                "title": hyd_title,
                "snippet": hyd_body[:2000],
            }
    return evidence


def _check_referenced_items(
    srv,
    conn,
    root_task_id: str | None,
    mine,
    min_epoch,
    src_space_id,
    src_space,
    src_min_epoch,
    referenced_art_ids: set[str],
    referenced_mem_ids: set[str],
    referenced_msg_ids: set[str],
    referenced_grid_ids: set[str],
    referenced_mon_ids: set[str],
) -> None:
    from session_svc.access.viewer_access.threads import message_visible_in_scope

    src_task_ep_row = conn.execute("select epoch from task where task_id = %s", (root_task_id,)).fetchone()
    src_task_ep = int(src_task_ep_row["epoch"]) if src_task_ep_row else 0

    if srv == "sandbox" and min_epoch > 0 and src_task_ep < min_epoch:
        raise HTTPException(404, "citation not found")

    if srv == "grids" and src_min_epoch > 0 and src_task_ep < src_min_epoch:
        raise HTTPException(404, "citation not found")

    if referenced_grid_ids:
        src_grids = conn.execute(
            "select grid_id, epoch, label_ids from grid where grid_id = any(%s) and space_id = %s",
            (sorted(referenced_grid_ids), src_space_id),
        ).fetchall()
        by_gid = {g["grid_id"]: g for g in src_grids}
        for gid in referenced_grid_ids:
            g = by_gid.get(gid)
            if not g or int(g["epoch"]) < src_min_epoch or not label_set_readable(g["label_ids"], mine):
                raise HTTPException(404, "citation not found")
            if src_min_epoch > 0 and src_task_ep < src_min_epoch:
                raise HTTPException(404, "citation not found")

    if referenced_msg_ids:
        src_msgs = conn.execute(
            """select message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id, created_at
                       from message where message_id = any(%s) and space_id = %s""",
            (sorted(referenced_msg_ids), src_space_id),
        ).fetchall()
        by_msgid = {m["message_id"]: m for m in src_msgs}
        for msgid in referenced_msg_ids:
            m = by_msgid.get(msgid)
            if not m or not message_visible_in_scope(conn, src_space, src_min_epoch, mine, m):
                raise HTTPException(404, "citation not found")

    if referenced_mon_ids:
        src_mons = conn.execute(
            "select monitor_id, epoch, label_ids from monitor where monitor_id = any(%s) and space_id = %s",
            (sorted(referenced_mon_ids), src_space_id),
        ).fetchall()
        by_mon = {m["monitor_id"]: m for m in src_mons}
        for mon_id in referenced_mon_ids:
            m = by_mon.get(mon_id)
            if not m or int(m["epoch"]) < src_min_epoch or not label_set_readable(m["label_ids"], mine):
                raise HTTPException(404, "citation not found")

    _IN_ROOM_SERVERS = frozenset(
        {
            "room_files",
            "memory",
            "grids",
            "conclave",
            "history",
            "artifacts",
            "diagrams",
            "scenarios",
            "monitors",
        }
    )
    resolved = (
        referenced_art_ids
        or referenced_mem_ids
        or referenced_grid_ids
        or referenced_msg_ids
        or referenced_mon_ids
    )
    if srv in _IN_ROOM_SERVERS and not resolved and src_task_ep < min_epoch:
        raise HTTPException(404, "citation not found")
