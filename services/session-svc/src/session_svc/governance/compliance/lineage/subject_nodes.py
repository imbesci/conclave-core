from __future__ import annotations

from typing import Any

from session_svc.governance.compliance.lineage.graph import Graph
from session_svc.governance.compliance.lineage.subject import Subject
from session_svc.governance.compliance.lineage.viewpoint import Viewpoint
from session_svc.spaces.epochs import epoch_info


def add_space(conn, graph: Graph, view: Viewpoint, subject: Subject) -> str:
    epoch, space = epoch_info(conn, subject.space_id, subject.epoch), view.space
    node = graph.add_node(
        f"space:{subject.space_id}:e{subject.epoch}",
        "space",
        f"{space['name']} (epoch {subject.epoch})",
        space_id=subject.space_id,
        space_kind=space["kind"],
        epoch=subject.epoch,
        participants=epoch["participants"] if epoch else [],
    )
    if view.sees_everything:
        graph.load_labels(conn, subject.label_ids)
    return node


def add_message(conn, graph: Graph, view: Viewpoint, subject: Subject, message: dict[str, Any]) -> None:
    body = message["body"]
    node = graph.add_node(
        f"message:{message['message_id']}",
        "message",
        f"Message in {view.space['name']}",
        message_id=message["message_id"],
        space_id=subject.space_id,
        epoch=subject.epoch,
    )
    if body.get("release_id"):
        _add_release(conn, graph, view, body["release_id"], node)
    elif view.sees_everything and body.get("shared_from_message_id"):
        graph.link(f"message:{body['shared_from_message_id']}", node, "shared_as")


def _add_release(conn, graph: Graph, view: Viewpoint, release_id: str, message_node: str) -> None:
    release = conn.execute("select * from release_request where release_id = %s", (release_id,)).fetchone()
    if not release:
        return
    node = f"release:{release_id}"
    details = {
        "release_id": release_id,
        "approver": release["approver"],
        "decided_at": release["decided_at"],
    }
    if view.sees_everything:
        details["justification"] = release["justification"]
        graph.link(f"message:{release['source_message_id']}", node, "redacted_from")
    graph.add_node(node, "release", f"Compliance release by {release['approver']}", **details)
    graph.link(node, message_node, "released_as")


def add_lone_artifact(graph: Graph, artifact: dict[str, Any], space_node: str) -> None:
    """Add a file that no visible run made."""
    node = graph.add_node(
        f"artifact:{artifact['artifact_id']}",
        "artifact",
        artifact["name"],
        artifact_id=artifact["artifact_id"],
        artifact_kind=artifact["kind"],
    )
    graph.link(space_node, node, "belongs_to")
