from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.access.viewer_access.threads import thread_root_visible
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.membership.child_tasks import LEFT_BY_UNFINISHED_CHILD
from session_svc.spaces.membership.lookups import _space
from session_svc.verification.citations.evidence_items import (
    _check_referenced_items,
    _collect_referenced_items,
    _hide_removed_evidence,
    _load_evidence_rows,
    _validate_citation_params,
)


def _citation_answer(
    srv,
    ref,
    conn,
    root_task_id: str | None,
    space_id: str | None,
    target_epoch: int | None,
    space,
    mine,
    mem,
    allow_comp_override,
    rows,
    evidence: dict[str, Any],
) -> dict:
    related_artifacts: list[dict[str, Any]] = []
    seen_art_ids: set[str] = set()
    if srv == "sandbox" or evidence.get("artifact_id"):
        tids = [
            r["task_id"]
            for r in conn.execute(
                "select task_id from task where root_task_id = %s", (root_task_id,)
            ).fetchall()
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
        from session_svc.access.viewer_access.approvals import compliance_may_see_space_item
        from session_svc.access.viewer_access.rooms import require_active_principal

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

        if not allow_comp_override and not thread_root_visible(conn, space, min_epoch, mine, thread_root_id):
            raise HTTPException(404, "citation not found")

        rows, evidence = _load_evidence_rows(
            srv, ref, conn, root_task_id, msg_label_ids, mine, allow_comp_override
        )

        if not allow_comp_override:
            src_space_id = space_id
            src_space = space
            src_min_epoch = min_epoch
            ev_from_space = evidence.get("from_space")
            if isinstance(ev_from_space, str) and ev_from_space.strip() and ev_from_space.strip() != space_id:
                src_space_id = ev_from_space.strip()
                src_space = conn.execute(
                    "select * from space where space_id = %s", (src_space_id,)
                ).fetchone()
                if not src_space:
                    raise HTTPException(404, "citation not found")
                src_mem = conn.execute(
                    "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                    (src_space_id, viewer),
                ).fetchone()
                if not src_mem:
                    raise HTTPException(404, "citation not found")
                src_min_epoch = int(src_mem["joined_epoch"]) if src_space["kind"] == "private" else 0

            (
                referenced_art_ids,
                referenced_mem_ids,
                referenced_msg_ids,
                referenced_grid_ids,
                referenced_mon_ids,
            ) = _collect_referenced_items(srv, ref, conn, evidence)

            evidence = _hide_removed_evidence(
                viewer,
                srv,
                ref,
                conn,
                mine,
                evidence,
                src_space_id,
                src_space,
                src_min_epoch,
                referenced_art_ids,
                referenced_mem_ids,
            )

            _check_referenced_items(
                srv,
                conn,
                root_task_id,
                mine,
                min_epoch,
                src_space_id,
                src_space,
                src_min_epoch,
                referenced_art_ids,
                referenced_mem_ids,
                referenced_msg_ids,
                referenced_grid_ids,
                referenced_mon_ids,
            )

        return _citation_answer(
            srv,
            ref,
            conn,
            root_task_id,
            space_id,
            target_epoch,
            space,
            mine,
            mem,
            allow_comp_override,
            rows,
            evidence,
        )
