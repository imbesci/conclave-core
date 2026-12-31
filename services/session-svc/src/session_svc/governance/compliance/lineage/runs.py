from __future__ import annotations

from typing import Any

from session_svc.governance.compliance.lineage.graph import Graph
from session_svc.governance.compliance.lineage.viewpoint import Viewpoint


def add_tasks(conn, graph: Graph, view: Viewpoint, root_task_id: str, space_node: str) -> list[str]:
    """Add the run's tasks that the viewer may see, and give back their ids."""
    rows = conn.execute(
        "select * from task where root_task_id = %s order by created_at", (root_task_id,)
    ).fetchall()
    tasks = view.visible(conn, rows)
    read = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
    ).fetchall()
    shows_titles = view.can_read([row["label_id"] for row in read])
    for task in tasks:
        node = _add_task(graph, task, task.get("title") if shows_titles else None)
        if task["parent_task_id"]:
            graph.link(f"task:{task['parent_task_id']}", node, "delegated")
        else:
            graph.link(space_node, node, "scoped_by")
    return [task["task_id"] for task in tasks]


def _add_task(graph: Graph, task: dict[str, Any], title: str | None) -> str:
    return graph.add_node(
        f"task:{task['task_id']}",
        "task",
        f"{title or task['agent_role'] + ' agent'} ({task['status']})",
        task_id=task["task_id"],
        role=task["agent_role"],
        task_title=title,
        requested_by=task["requested_by"],
        status=task["status"],
        epoch=task["epoch"],
        scope=task["scope"],
    )


def add_sources(conn, graph: Graph, view: Viewpoint, task_ids: list[str]) -> None:
    """Add what the tasks read. Only compliance sees the labels of each source."""
    reads = conn.execute(
        """
        select distinct task_id, server, object_ref, label_id
        from read_log where task_id = any(%s)
        order by server, object_ref
        """,
        (task_ids,),
    ).fetchall()
    if view.sees_everything:
        graph.load_labels(conn, sorted({read["label_id"] for read in reads}))
    for read in reads:
        if not view.sees_everything and read["label_id"] not in view.viewer.label_ids:
            continue
        ref = read["object_ref"] or "derived"
        details: dict[str, Any] = {"server": read["server"], "object_ref": ref}
        if view.sees_everything:
            details["label_id"] = read["label_id"]
            details["label"] = graph.labels.get(read["label_id"])
        node = graph.add_node(
            f"source:{read['server']}:{ref}", "source", f"{ref} ({read['server']})", **details
        )
        graph.link(node, f"task:{read['task_id']}", "read_by")
