"""Task source extraction and viewer-entitled click-to-verify citation evidence."""

from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from .compliance import expire_wall_crossings
from .helpers import LEFT_BY_UNFINISHED_CHILD, _context_label_set, _space, _task
from .viewer_access import thread_root_visible

# High enough that a long run keeps every source: the list is sorted by server, so a low cap silently drops whole servers.
MAX_TASK_SOURCES = 300


def _task_sources(conn, root_task_id: str) -> list[dict]:
    """Deduplicated source citations read by a task tree (real evidence ranked ahead of pins; never label IDs)."""
    rows = conn.execute(
        """
        select server, object_ref, evidence
        from (
          select distinct on (server, object_ref)
                 server, object_ref, evidence
          from read_log
          where root_task_id = %s
            and object_ref is not null
            and object_ref <> ''
            and object_ref <> 'derived'
            and server not in ('skills', 'history', 'prompt', 'steer')
            and (evidence ->> 'private_to_owner') is null
            and not (server = 'memory' and coalesce(evidence ->> 'scope', '') in ('personal', 'session', 'shared'))
          order by server, object_ref, (evidence <> '{}'::jsonb) desc, id desc
        ) dedup
        order by (server = 'memory') asc, server asc, object_ref asc
        limit %s
        """,
        (root_task_id, MAX_TASK_SOURCES),
    ).fetchall()
    out: list[dict] = []
    for r in rows:
        ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
        item: dict[str, Any] = {"server": r["server"], "object_ref": r["object_ref"]}
        if ev.get("kind"):
            item["kind"] = str(ev["kind"])
        if ev.get("title"):
            item["title"] = str(ev["title"])[:140]
        if r["server"] == "store1" and isinstance(ev.get("query"), dict):
            item["widget"] = True  # it can be put on somebody's Home page (`widget_making`)
        out.append(item)
    return out


_ALLOWED_CITATION_SERVERS = frozenset({"store1", "docs", "room_files", "memory", "crm", "sandbox", "artifacts", "grids", "conclave"})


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


def _load_citation_evidence(
    db: Database,
    server: str,
    object_ref: str,
    viewer: str,
    message_id: str | None = None,
    task_id: str | None = None,
) -> dict:
    """Click-to-Verify Citation Drawer: return exact passage, SQL row, CRM note, or sandbox cell + inputs,
    re-checked LIVE against `viewer_permitted`, space membership, message label set, same-space task binding,
    and strict zero private-room god-mode (`joined_epoch`)."""
    srv, ref = _validate_citation_params(server, object_ref)
    with db.tx() as conn:
        from .viewer_access import compliance_may_see_space_item, require_active_principal

        person = require_active_principal(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)

        root_task_id: str | None = None
        space_id: str | None = None
        target_epoch: int | None = None
        msg_label_ids: list[int] | None = None
        thread_root_id: str | None = None
        if message_id:
            msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
            if not msg or not msg.get("task_id"):
                raise HTTPException(404, "citation not found")
            t = conn.execute("select * from task where task_id = %s", (msg["task_id"],)).fetchone()
            # H3: Shared or redirected messages MUST NOT expose another space's task tree reads or artifacts!
            if not t or t["space_id"] != msg["space_id"]:
                raise HTTPException(404, "citation not found")
            root_task_id = t["root_task_id"]
            space_id = msg["space_id"]
            target_epoch = msg["epoch"]
            msg_label_ids = list(msg.get("label_ids") or [])
            thread_root_id = msg.get("thread_root_id") or t.get("thread_root_id")
        elif task_id:
            t = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not t:
                raise HTTPException(404, "citation not found")
            root_task_id = t["root_task_id"]
            space_id = t["space_id"]
            target_epoch = t["epoch"]
            thread_root_id = t.get("thread_root_id")
        else:
            raise HTTPException(400, "provide message_id or task_id")

        space = _space(conn, space_id, for_update=False)
        mine = set(viewer_permitted(conn, viewer))
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        min_epoch = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0
        # Single Compliance rule: division rooms or explicitly submitted releases / compliance approvals only.
        allow_comp_override = (not mem) and compliance_may_see_space_item(
            conn,
            space,
            viewer,
            person=person,
            message_id=message_id,
            task_id=root_task_id if task_id else None,
        )
        if allow_comp_override:
            conn.execute(
                "insert into audit_event (stream, record_id, op, record) values ('citation_access', %s, 'read', %s)",
                (
                    f"{srv}:{ref}",
                    json.dumps({"viewer": viewer, "message_id": message_id, "task_id": task_id}),
                ),
            )
        elif not mem or (target_epoch or 0) < min_epoch:
            raise HTTPException(404, "citation not found")

        # C3: A reply or task inside a pre-join or restricted-label thread stays hidden.
        if not allow_comp_override and not thread_root_visible(conn, space, min_epoch, mine, thread_root_id):
            raise HTTPException(404, "citation not found")

        # H2: On message_id path, viewer must ALSO be entitled to read the message's own label set!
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

        # Live entitlement re-check: viewer must STILL be permitted to read every label on this source
        # (and for sandbox cells, every label in the task tree's context since sandbox outputs carry the union).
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

        # P1-H2 / B4: Never reveal quoted evidence from ANY unpromoted (pre-join), deleted, or unclassified
        # room source (files/artifacts, chunks, memories, messages, grids, monitors, or cross-room conclave citations)!
        if not allow_comp_override:
            from .viewer_access import message_visible_in_scope

            src_space_id = space_id
            src_space = space
            src_min_epoch = min_epoch
            ev_from_space = evidence.get("from_space")
            if isinstance(ev_from_space, str) and ev_from_space.strip() and ev_from_space.strip() != space_id:
                src_space_id = ev_from_space.strip()
                src_space = conn.execute("select * from space where space_id = %s", (src_space_id,)).fetchone()
                if not src_space:
                    raise HTTPException(404, "citation not found")
                src_mem = conn.execute(
                    "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                    (src_space_id, viewer),
                ).fetchone()
                if not src_mem:
                    raise HTTPException(404, "citation not found")
                src_min_epoch = int(src_mem["joined_epoch"]) if src_space["kind"] == "private" else 0

            _IN_ROOM_SERVERS = frozenset(
                {"room_files", "memory", "grids", "conclave", "history", "artifacts", "diagrams", "scenarios", "monitors"}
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
            # Only resolve chunk_id against room-local space_file_chunk for in-room servers (not external `docs` store!).
            if srv in _IN_ROOM_SERVERS:
                ev_buckets.append(("chunk_id", referenced_chunk_ids))
            for key, bucket in ev_buckets:
                val = evidence.get(key)
                if isinstance(val, str) and val.strip():
                    bucket.add(val.strip())

            # For server='conclave' / 'history', extract any room object IDs from compound refs.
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
                from .memory_engine import can_viewer_read_memory

                # Also reject private_to_owner memory citations for anyone other than the owner.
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
                # C3: Personal/session/shared read_log evidence stores only metadata+hash (zero plaintext in WORM),
                # so hydrate title/body live from the authorized memory row (or accepted share copy) for the viewer.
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

            src_task_ep_row = conn.execute(
                "select epoch from task where task_id = %s", (root_task_id,)
            ).fetchone()
            src_task_ep = int(src_task_ep_row["epoch"]) if src_task_ep_row else 0

            # R3-H2: Sandbox Python cell evidence (stdout/code/inputs) from a pre-join task may contain
            # text from pre-join room files and carries no artifact_id — block when task predates viewer join!
            if srv == "sandbox" and min_epoch > 0 and src_task_ep < min_epoch:
                raise HTTPException(404, "citation not found")

            # R3-M-c: Grid citations snapshot answers at read time, including rows later deleted before promotion —
            # block ANY grid citation from a task that predates the viewer's join epoch!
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

            # Fail closed for any room-local server whose object_ref could not be resolved to a visible live object
            # when the citation came from an earlier (pre-join) task epoch!
            _IN_ROOM_SERVERS = frozenset({"room_files", "memory", "grids", "conclave", "history", "artifacts", "diagrams", "scenarios", "monitors"})
            resolved = (
                referenced_art_ids or referenced_mem_ids or referenced_grid_ids or referenced_msg_ids or referenced_mon_ids
            )
            if srv in _IN_ROOM_SERVERS and not resolved and src_task_ep < min_epoch:
                raise HTTPException(404, "citation not found")

        related_artifacts: list[dict[str, Any]] = []
        seen_art_ids: set[str] = set()
        if srv == "sandbox" or evidence.get("artifact_id"):
            tids = [
                r["task_id"]
                for r in conn.execute("select task_id from task where root_task_id = %s", (root_task_id,)).fetchall()
            ]
            arts = conn.execute(
                f"""select a.artifact_id, a.name, a.kind, a.size_bytes, a.label_ids, a.epoch, a.space_id, a.created_at
                    from artifact a join task t on t.task_id = a.task_id
                    where a.task_id = any(%s) and (%s or (a.deleted_at is null and not {LEFT_BY_UNFINISHED_CHILD}))
                    order by a.created_at desc""",
                (tids, allow_comp_override),
            ).fetchall()
            ev_art_id = evidence.get("artifact_id")
            if isinstance(ev_art_id, str) and ev_art_id:
                extra_art = conn.execute(
                    f"""select a.artifact_id, a.name, a.kind, a.size_bytes, a.label_ids, a.epoch, a.space_id, a.created_at
                        from artifact a left join task t on t.task_id = a.task_id
                        where a.artifact_id = %s and a.space_id = %s
                          and (%s or (a.deleted_at is null and not {LEFT_BY_UNFINISHED_CHILD}))""",
                    (ev_art_id, space_id, allow_comp_override),
                ).fetchone()
                if extra_art:
                    arts = [extra_art, *arts]
            for a in arts:
                if a["artifact_id"] in seen_art_ids:
                    continue
                if space["kind"] == "private" and mem and a["epoch"] < mem["joined_epoch"]:
                    continue
                if allow_comp_override or label_set_readable(a["label_ids"], mine):
                    seen_art_ids.add(a["artifact_id"])
                    related_artifacts.append(
                        {
                            "artifact_id": a["artifact_id"],
                            "name": a["name"],
                            "kind": a["kind"],
                            "size_bytes": a["size_bytes"],
                        }
                    )

        return {
            "server": srv,
            "object_ref": ref,
            "kind": evidence.get("kind") or ("sandbox_cell" if srv == "sandbox" else "record"),
            "title": evidence.get("title") or ref,
            "verified_live": True,
            "space_id": space_id,
            "space_name": space["name"],
            "epoch": target_epoch,
            "task_id": rows[0]["task_id"],
            "root_task_id": root_task_id,
            "read_at": rows[0]["read_at"],
            "evidence": evidence,
            "related_artifacts": related_artifacts,
        }


def build_citations_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/tasks/{task_id}/sources")
    def get_task_sources(task_id: str, _=ServiceCaller) -> list[dict]:
        with db.tx() as conn:
            task = _task(conn, task_id)
            return _task_sources(conn, task["root_task_id"])

    @router.get("/v1/citations")
    def get_citation_evidence_query(
        server: str,
        object_ref: str,
        viewer: str,
        message_id: str | None = None,
        task_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Query-parameter citation lookup (C1: immune to URL path-traversal/normalization)."""
        return _load_citation_evidence(db, server, object_ref, viewer, message_id=message_id, task_id=task_id)


    @router.get("/v1/citations/{server}/{object_ref:path}")
    def get_citation_evidence(
        server: str,
        object_ref: str,
        viewer: str,
        message_id: str | None = None,
        task_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        return _load_citation_evidence(db, server, object_ref, viewer, message_id=message_id, task_id=task_id)

    return router
