from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable

from session_svc.spaces.epochs import epoch_info


def _find_root_task(conn, msg, art, root_task_id):
    if msg and not root_task_id:
        if msg["task_id"]:
            t = conn.execute("select root_task_id from task where task_id = %s", (msg["task_id"],)).fetchone()
            root_task_id = t["root_task_id"] if t else None
        if not root_task_id:
            orig_id = msg["body"].get("source_message_id") or msg["body"].get("shared_from_message_id")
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
        t = conn.execute("select root_task_id from task where task_id = %s", (art["task_id"],)).fetchone()
        root_task_id = t["root_task_id"] if t else None
    return root_task_id


def _add_task_nodes(
    conn,
    mine,
    root_task_id,
    comp_view,
    edges: list[dict[str, str]],
    space_node,
    add_node,
    label_map: dict[int, dict],
    visible_here,
):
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
            edges.append({"from": f"task:{t['parent_task_id']}", "to": tid, "relation": "delegated"})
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
    return tids


def _add_output_nodes(
    viewer: str, conn, comp_view, edges: list[dict[str, str]], add_node, visible_here, tids
) -> None:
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
        edges.append({"from": f"task:{ap['task_id']}", "to": apid, "relation": "requested_action"})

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


def _add_message_nodes(
    conn, msg, space_id, target_epoch, space, comp_view, edges: list[dict[str, str]], add_node
) -> None:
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
            rr = conn.execute("select * from release_request where release_id = %s", (rel_id,)).fetchone()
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


def _record_lineage_view(
    viewer: str,
    message_id: str | None,
    artifact_id: str | None,
    task_id: str | None,
    approval_id: str | None,
    conn,
) -> None:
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


def _add_space_and_label_nodes(
    conn, space_id, target_epoch, target_labels: list[int], space, comp_view, add_node
):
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
    return space_node, label_map


def _add_message_links(conn, root_task_id, edges: list[dict[str, str]], add_node, tids, visible_here) -> None:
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
