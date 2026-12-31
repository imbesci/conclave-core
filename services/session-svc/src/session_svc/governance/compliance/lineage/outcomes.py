from __future__ import annotations

from session_svc.governance.compliance.lineage.graph import Graph
from session_svc.governance.compliance.lineage.viewpoint import Viewpoint


def add_files(conn, graph: Graph, view: Viewpoint, task_ids: list[str]) -> None:
    rows = conn.execute(
        "select * from artifact where task_id = any(%s) order by created_at", (task_ids,)
    ).fetchall()
    for artifact in view.visible(conn, rows):
        node = graph.add_node(
            f"artifact:{artifact['artifact_id']}",
            "artifact",
            artifact["name"],
            artifact_id=artifact["artifact_id"],
            artifact_kind=artifact["kind"],
            size_bytes=artifact["size_bytes"],
        )
        graph.link(f"task:{artifact['task_id']}", node, "exported")


def add_approvals(conn, graph: Graph, view: Viewpoint, task_ids: list[str]) -> None:
    """Add what the run asked to do. Members only see the requests that were theirs to decide."""
    rows = conn.execute(
        "select * from approval where task_id = any(%s) order by created_at", (task_ids,)
    ).fetchall()
    for approval in rows:
        if not view.sees_everything and approval["approver"] != view.viewer.principal_id:
            continue
        node = graph.add_node(
            f"approval:{approval['approval_id']}",
            "approval",
            f"{approval['tool']} ({approval['status']})",
            approval_id=approval["approval_id"],
            approver=approval["approver"],
            status=approval["status"],
            to=approval["summary"].get("to"),
            decided_at=approval["decided_at"],
        )
        graph.link(f"task:{approval['task_id']}", node, "requested_action")


def add_questions(conn, graph: Graph, view: Viewpoint, task_ids: list[str]) -> None:
    rows = conn.execute(
        "select * from agent_question where task_id = any(%s) order by created_at", (task_ids,)
    ).fetchall()
    for question in view.visible(conn, rows):
        node = graph.add_node(
            f"question:{question['question_id']}",
            "question",
            f"Question ({question['status']})",
            question_id=question["question_id"],
            message_id=question["message_id"],
            status=question["status"],
            answered_by=question["answered_by"],
            settled_at=question["settled_at"],
        )
        graph.link(f"task:{question['task_id']}", node, "asked")


def add_answers(conn, graph: Graph, view: Viewpoint, task_ids: list[str], root_task_id: str) -> None:
    rows = conn.execute(
        "select message_id, space_id, epoch, thread_root_id, label_ids from message where task_id = any(%s) and kind = 'agent'",
        (task_ids,),
    ).fetchall()
    for message in view.visible(conn, rows):
        node = graph.add_node(
            f"message:{message['message_id']}",
            "message",
            f"Answer in {message['space_id']}",
            message_id=message["message_id"],
            space_id=message["space_id"],
            epoch=message["epoch"],
        )
        graph.link(f"task:{root_task_id}", node, "delivered")
