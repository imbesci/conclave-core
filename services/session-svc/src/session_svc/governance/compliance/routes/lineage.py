from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.epochs import epoch_info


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
                if msg and not root_task_id:
                    if msg["task_id"]:
                        t = conn.execute(
                            "select root_task_id from task where task_id = %s", (msg["task_id"],)
                        ).fetchone()
                        root_task_id = t["root_task_id"] if t else None
                    if not root_task_id:
                        orig_id = msg["body"].get("source_message_id") or msg["body"].get(
                            "shared_from_message_id"
                        )
                        if orig_id:
                            orig = conn.execute(
                                "select task_id from message where message_id = %s", (orig_id,)
                            ).fetchone()
                            if orig and orig["task_id"]:
                                t = conn.execute(
                                    "select root_task_id from task where task_id = %s", (orig["task_id"],)
                                ).fetchone()
                                root_task_id = t["root_task_id"] if t else None
                elif art and not root_task_id and art["task_id"]:
                    t = conn.execute(
                        "select root_task_id from task where task_id = %s", (art["task_id"],)
                    ).fetchone()
                    root_task_id = t["root_task_id"] if t else None
                conn.execute(
                    "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
                    (
                        message_id or artifact_id or task_id or approval_id or "",
                        json.dumps(
                            {
                                "viewer": viewer,
                                "message_id": message_id,
                                "artifact_id": artifact_id,
                                "task_id": task_id,
                                "approval_id": approval_id,
                            }
                        ),
                    ),
                )

            comp_view = allow_comp_lineage

            nodes: list[dict[str, Any]] = []
            edges: list[dict[str, str]] = []
            seen_nodes: set[str] = set()

            def add_node(nid: str, kind: str, title: str, **meta: Any) -> None:
                if nid not in seen_nodes:
                    seen_nodes.add(nid)
                    nodes.append({"id": nid, "kind": kind, "title": title, **meta})

            ep = epoch_info(conn, space_id, target_epoch)
            space_node = f"space:{space_id}:e{target_epoch}"
            add_node(
                space_node,
                "space",
                f"{space['name']} (epoch {target_epoch})",
                space_id=space_id,
                space_kind=space["kind"],
                epoch=target_epoch,
                participants=ep["participants"] if ep else [],
            )

            label_map: dict[int, dict] = {}
            if comp_view and target_labels:
                for lr in conn.execute(
                    "select label_id, all_of, any_of, none_of from label where label_id = any(%s)",
                    (target_labels,),
                ).fetchall():
                    label_map[lr["label_id"]] = {
                        "all_of": lr["all_of"],
                        "any_of": lr["any_of"],
                        "none_of": lr["none_of"],
                    }

            if root_task_id:
                tasks = conn.execute(
                    "select * from task where root_task_id = %s order by created_at", (root_task_id,)
                ).fetchall()
                tasks = visible_here(tasks)
                tids = [t["task_id"] for t in tasks]
                context_labels = [
                    r["label_id"]
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
                    ).fetchall()
                ]
                show_titles = comp_view or label_set_readable(context_labels, mine)
                for t in tasks:
                    tid = f"task:{t['task_id']}"
                    title = t.get("title") if show_titles else None
                    add_node(
                        tid,
                        "task",
                        f"{title or t['agent_role'] + ' agent'} ({t['status']})",
                        task_id=t["task_id"],
                        role=t["agent_role"],
                        task_title=title,
                        requested_by=t["requested_by"],
                        status=t["status"],
                        epoch=t["epoch"],
                        scope=t["scope"],
                    )
                    if t["parent_task_id"]:
                        edges.append(
                            {"from": f"task:{t['parent_task_id']}", "to": tid, "relation": "delegated"}
                        )
                    else:
                        edges.append({"from": space_node, "to": tid, "relation": "scoped_by"})

                reads = conn.execute(
                    """
                    select distinct task_id, server, object_ref, label_id
                    from read_log where task_id = any(%s)
                    order by server, object_ref
                    """,
                    (tids,),
                ).fetchall()
                if comp_view:
                    all_lids = sorted({r["label_id"] for r in reads})
                    if all_lids:
                        for lr in conn.execute(
                            "select label_id, all_of, any_of, none_of from label where label_id = any(%s)",
                            (all_lids,),
                        ).fetchall():
                            label_map[lr["label_id"]] = {
                                "all_of": lr["all_of"],
                                "any_of": lr["any_of"],
                                "none_of": lr["none_of"],
                            }
                for r in reads:
                    if not comp_view and r["label_id"] not in mine:
                        continue
                    ref = r["object_ref"] or "derived"
                    sid = f"source:{r['server']}:{ref}"
                    meta: dict[str, Any] = {"server": r["server"], "object_ref": ref}
                    if comp_view:
                        meta["label_id"] = r["label_id"]
                        meta["label"] = label_map.get(r["label_id"])
                    add_node(sid, "source", f"{ref} ({r['server']})", **meta)
                    edges.append({"from": sid, "to": f"task:{r['task_id']}", "relation": "read_by"})

                arts = conn.execute(
                    "select * from artifact where task_id = any(%s) order by created_at", (tids,)
                ).fetchall()
                for a in visible_here(arts):
                    aid = f"artifact:{a['artifact_id']}"
                    add_node(
                        aid,
                        "artifact",
                        a["name"],
                        artifact_id=a["artifact_id"],
                        artifact_kind=a["kind"],
                        size_bytes=a["size_bytes"],
                    )
                    edges.append({"from": f"task:{a['task_id']}", "to": aid, "relation": "exported"})

                linked: set[tuple[str, str, str]] = set()

                def link(source: str, target: str, relation: str) -> None:
                    if (source, target, relation) not in linked:
                        linked.add((source, target, relation))
                        edges.append({"from": source, "to": target, "relation": relation})

                def add_session(session_id: str, session_kind: str | None, **meta: Any) -> str:
                    nid = f"session:{session_id}"
                    title = f"Python session ({session_kind})" if session_kind else "Python session"
                    add_node(
                        nid,
                        "sandbox_session",
                        title,
                        session_id=session_id,
                        session_kind=session_kind,
                        **meta,
                    )
                    return nid

                sandbox_events = conn.execute(
                    """select task_id, session_id, session_kind, sandbox_id, parent_session_id, occurred_at, created_at
                       from sandbox_audit_event where task_id = any(%s)
                       order by occurred_at, source_event_id nulls last, created_at, event_id""",
                    (tids,),
                ).fetchall()
                for ev in sandbox_events:
                    add_session(
                        ev["session_id"],
                        ev["session_kind"],
                        occurred_at=ev["occurred_at"],
                        created_at=ev["created_at"],
                    )
                for ev in sandbox_events:
                    task_node, session_node = f"task:{ev['task_id']}", f"session:{ev['session_id']}"
                    link(task_node, session_node, "used_session")
                    if ev["sandbox_id"]:
                        sandbox_node = f"sandbox:{ev['sandbox_id']}"
                        add_node(
                            sandbox_node,
                            "sandbox",
                            "Sandbox",
                            sandbox_id=ev["sandbox_id"],
                            occurred_at=ev["occurred_at"],
                            created_at=ev["created_at"],
                        )
                        link(task_node, sandbox_node, "ran_in")
                    if ev["parent_session_id"]:
                        link(add_session(ev["parent_session_id"], None), session_node, "seeded")

                aprs = conn.execute(
                    "select * from approval where task_id = any(%s) order by created_at", (tids,)
                ).fetchall()
                for ap in aprs:
                    if not comp_view and ap["approver"] != viewer:
                        continue
                    apid = f"approval:{ap['approval_id']}"
                    add_node(
                        apid,
                        "approval",
                        f"{ap['tool']} ({ap['status']})",
                        approval_id=ap["approval_id"],
                        approver=ap["approver"],
                        status=ap["status"],
                        to=ap["summary"].get("to"),
                        decided_at=ap["decided_at"],
                    )
                    edges.append(
                        {"from": f"task:{ap['task_id']}", "to": apid, "relation": "requested_action"}
                    )

                asked = conn.execute(
                    "select * from agent_question where task_id = any(%s) order by created_at", (tids,)
                ).fetchall()
                for q in visible_here(asked):
                    qid = f"question:{q['question_id']}"
                    add_node(
                        qid,
                        "question",
                        f"Question ({q['status']})",
                        question_id=q["question_id"],
                        message_id=q["message_id"],
                        status=q["status"],
                        answered_by=q["answered_by"],
                        settled_at=q["settled_at"],
                    )
                    edges.append({"from": f"task:{q['task_id']}", "to": qid, "relation": "asked"})

                msgs = conn.execute(
                    "select message_id, space_id, epoch, thread_root_id, label_ids from message where task_id = any(%s) and kind = 'agent'",
                    (tids,),
                ).fetchall()
                for dm in visible_here(msgs):
                    mid = f"message:{dm['message_id']}"
                    add_node(
                        mid,
                        "message",
                        f"Answer in {dm['space_id']}",
                        message_id=dm["message_id"],
                        space_id=dm["space_id"],
                        epoch=dm["epoch"],
                    )
                    edges.append({"from": f"task:{root_task_id}", "to": mid, "relation": "delivered"})

            if msg:
                mid = f"message:{msg['message_id']}"
                add_node(
                    mid,
                    "message",
                    f"Message in {space['name']}",
                    message_id=msg["message_id"],
                    space_id=space_id,
                    epoch=target_epoch,
                )
                if msg["body"].get("release_id"):
                    rel_id = msg["body"]["release_id"]
                    rr = conn.execute(
                        "select * from release_request where release_id = %s", (rel_id,)
                    ).fetchone()
                    if rr:
                        rnid = f"release:{rel_id}"
                        rel_meta: dict[str, Any] = {
                            "release_id": rel_id,
                            "approver": rr["approver"],
                            "decided_at": rr["decided_at"],
                        }
                        if comp_view:
                            rel_meta["justification"] = rr["justification"]
                            edges.append(
                                {
                                    "from": f"message:{rr['source_message_id']}",
                                    "to": rnid,
                                    "relation": "redacted_from",
                                }
                            )
                        add_node(rnid, "release", f"Compliance release by {rr['approver']}", **rel_meta)
                        edges.append({"from": rnid, "to": mid, "relation": "released_as"})
                elif comp_view and msg["body"].get("shared_from_message_id"):
                    edges.append(
                        {
                            "from": f"message:{msg['body']['shared_from_message_id']}",
                            "to": mid,
                            "relation": "shared_as",
                        }
                    )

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
