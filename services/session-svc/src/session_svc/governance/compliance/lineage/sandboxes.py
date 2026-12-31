from __future__ import annotations

from typing import Any

from session_svc.governance.compliance.lineage.graph import Graph


def add_sandboxes(conn, graph: Graph, task_ids: list[str]) -> None:
    """Add the Python sessions the tasks used, the sandboxes those ran in and the sessions they grew out of."""
    events = conn.execute(
        """select task_id, session_id, session_kind, sandbox_id, parent_session_id, occurred_at, created_at
           from sandbox_audit_event where task_id = any(%s)
           order by occurred_at, source_event_id nulls last, created_at, event_id""",
        (task_ids,),
    ).fetchall()
    for event in events:
        _add_session(graph, event["session_id"], event["session_kind"], **_times(event))
    for event in events:
        task, session = f"task:{event['task_id']}", f"session:{event['session_id']}"
        graph.link_once(task, session, "used_session")
        if event["sandbox_id"]:
            sandbox = graph.add_node(
                f"sandbox:{event['sandbox_id']}",
                "sandbox",
                "Sandbox",
                sandbox_id=event["sandbox_id"],
                **_times(event),
            )
            graph.link_once(task, sandbox, "ran_in")
        if event["parent_session_id"]:
            parent = _add_session(graph, event["parent_session_id"], None)
            graph.link_once(parent, session, "seeded")


def _times(event: dict[str, Any]) -> dict[str, Any]:
    return {"occurred_at": event["occurred_at"], "created_at": event["created_at"]}


def _add_session(graph: Graph, session_id: str, kind: str | None, **times: Any) -> str:
    return graph.add_node(
        f"session:{session_id}",
        "sandbox_session",
        f"Python session ({kind})" if kind else "Python session",
        session_id=session_id,
        session_kind=kind,
        **times,
    )
