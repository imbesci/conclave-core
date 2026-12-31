from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.governance.compliance.routes.lineage_graph import (
    _add_message_links,
    _add_message_nodes,
    _add_output_nodes,
    _add_space_and_label_nodes,
    _add_task_nodes,
    _find_root_task,
    _record_lineage_view,
)
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def add_lineage_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/lineage")
    def lineage(
        viewer: str,
        message_id: str | None = None,
        artifact_id: str | None = None,
        task_id: str | None = None,
        approval_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Trace the immutable provenance DAG.

        * Compliance officers (`is_compliance=True`) see full cross-space provenance and labels (and every
          compliance lineage lookup is recorded in `audit_event`).
        * Regular room members ONLY see nodes within their current space (respecting `joined_epoch` and
          `viewer_permitted`); cross-space source task trees, approvals, and release justifications are never leaked.
        """
        with db.tx() as conn:
            from session_svc.access.viewer_access.approvals import compliance_may_see_space_item
            from session_svc.access.viewer_access.rooms import require_active_principal
            from session_svc.access.viewer_access.threads import hidden_thread_roots, thread_root_visible

            person = require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            mine = set(viewer_permitted(conn, viewer))

            msg = None
            art = None
            apr = None
            root_task_id = None
            space_id = None
            target_epoch = None
            target_labels: list[int] = []
            target_thread_root_id: str | None = None

            if message_id:
                msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
                if not msg:
                    raise HTTPException(404, "unknown message")
                space_id, target_epoch, target_labels = msg["space_id"], msg["epoch"], list(msg["label_ids"])
                target_thread_root_id = msg.get("thread_root_id")
                if msg["task_id"]:
                    t = conn.execute(
                        "select root_task_id, space_id, thread_root_id from task where task_id = %s",
                        (msg["task_id"],),
                    ).fetchone()
                    if t and t["space_id"] == space_id:
                        root_task_id = t["root_task_id"]
                        if not target_thread_root_id:
                            target_thread_root_id = t.get("thread_root_id")
            elif artifact_id:
                art = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
                if not art:
                    raise HTTPException(404, "unknown artifact")
                space_id, target_epoch, target_labels = art["space_id"], art["epoch"], list(art["label_ids"])
                if art["task_id"]:
                    t = conn.execute(
                        "select root_task_id, space_id from task where task_id = %s", (art["task_id"],)
                    ).fetchone()
                    if t and t["space_id"] == space_id:
                        root_task_id = t["root_task_id"]
            elif approval_id:
                apr = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
                if not apr:
                    raise HTTPException(404, "unknown approval")
                t = conn.execute("select * from task where task_id = %s", (apr["task_id"],)).fetchone()
                root_task_id, space_id, target_epoch = t["root_task_id"], t["space_id"], t["epoch"]
                target_thread_root_id = t.get("thread_root_id")
                target_labels = [
                    r["label_id"]
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
                    ).fetchall()
                ]
            elif task_id:
                t = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
                if not t:
                    raise HTTPException(404, "unknown task")
                root_task_id, space_id, target_epoch = t["root_task_id"], t["space_id"], t["epoch"]
                target_thread_root_id = t.get("thread_root_id")
                target_labels = [
                    r["label_id"]
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
                    ).fetchall()
                ]
            else:
                raise HTTPException(400, "provide message_id, artifact_id, task_id or approval_id")

            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            allow_comp_lineage = compliance_may_see_space_item(
                conn,
                space,
                viewer,
                person=person,
                message_id=message_id,
                approval=apr,
                task_id=root_task_id if (task_id or approval_id) else None,
            )
            min_ep = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0

            def visible_here(rows: list[dict]) -> list[dict]:
                """The rows a regular member may see: in this room, since they joined, in a thread they can open."""
                if allow_comp_lineage:
                    return rows
                here = [r for r in rows if r["space_id"] == space_id and r["epoch"] >= min_ep]
                hidden = hidden_thread_roots(
                    conn, space, min_ep, mine, {r.get("thread_root_id") for r in here}
                )
                return [
                    r
                    for r in here
                    if r.get("thread_root_id") not in hidden
                    and label_set_readable(r.get("label_ids") or [], mine)
                ]

            if not allow_comp_lineage:
                if not mem or target_epoch < min_ep:
                    raise HTTPException(404, "not found")
                if not label_set_readable(target_labels, mine):
                    raise HTTPException(404, "not found")
                if not thread_root_visible(conn, space, min_ep, mine, target_thread_root_id):
                    raise HTTPException(404, "not found")
            else:
                root_task_id = _find_root_task(conn, msg, art, root_task_id)
                _record_lineage_view(viewer, message_id, artifact_id, task_id, approval_id, conn)

            comp_view = allow_comp_lineage

            nodes: list[dict[str, Any]] = []
            edges: list[dict[str, str]] = []
            seen_nodes: set[str] = set()

            def add_node(nid: str, kind: str, title: str, **meta: Any) -> None:
                if nid not in seen_nodes:
                    seen_nodes.add(nid)
                    nodes.append({"id": nid, "kind": kind, "title": title, **meta})

            space_node, label_map = _add_space_and_label_nodes(
                conn, space_id, target_epoch, target_labels, space, comp_view, add_node
            )

            if root_task_id:
                tids = _add_task_nodes(
                    conn, mine, root_task_id, comp_view, edges, space_node, add_node, label_map, visible_here
                )

                _add_output_nodes(viewer, conn, comp_view, edges, add_node, visible_here, tids)

                _add_message_links(conn, root_task_id, edges, add_node, tids, visible_here)

            _add_message_nodes(conn, msg, space_id, target_epoch, space, comp_view, edges, add_node)

            if art and not root_task_id:
                aid = f"artifact:{art['artifact_id']}"
                add_node(
                    aid, "artifact", art["name"], artifact_id=art["artifact_id"], artifact_kind=art["kind"]
                )
                edges.append({"from": space_node, "to": aid, "relation": "belongs_to"})

        return {
            "compliance_view": comp_view,
            "space_id": space_id,
            "epoch": target_epoch,
            "nodes": nodes,
            "edges": edges,
            "labels": list(label_map.values()) if comp_view else None,
        }
