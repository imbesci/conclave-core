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
            and server not in ('skills', 'history')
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
