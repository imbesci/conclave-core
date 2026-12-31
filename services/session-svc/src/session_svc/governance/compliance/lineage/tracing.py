from __future__ import annotations

from session_svc.governance.compliance.lineage.graph import Graph
from session_svc.governance.compliance.lineage.outcomes import (
    add_answers,
    add_approvals,
    add_files,
    add_questions,
)
from session_svc.governance.compliance.lineage.runs import add_sources, add_tasks
from session_svc.governance.compliance.lineage.sandboxes import add_sandboxes
from session_svc.governance.compliance.lineage.subject import (
    Asked,
    find_subject,
    record_compliance_view,
    with_origin_elsewhere,
)
from session_svc.governance.compliance.lineage.subject_nodes import (
    add_lone_artifact,
    add_message,
    add_space,
)
from session_svc.governance.compliance.lineage.viewpoint import load_viewer, view_from


def trace_origin(conn, principal_id: str, asked: Asked) -> dict:
    viewer = load_viewer(conn, principal_id)
    subject = find_subject(conn, asked)
    view = view_from(conn, viewer, asked, subject)
    if view.sees_everything:
        subject = with_origin_elsewhere(conn, subject)
        record_compliance_view(conn, principal_id, asked)

    graph = Graph()
    space_node = add_space(conn, graph, view, subject)
    if subject.root_task_id:
        task_ids = add_tasks(conn, graph, view, subject.root_task_id, space_node)
        add_sources(conn, graph, view, task_ids)
        add_files(conn, graph, view, task_ids)
        add_sandboxes(conn, graph, task_ids)
        add_approvals(conn, graph, view, task_ids)
        add_questions(conn, graph, view, task_ids)
        add_answers(conn, graph, view, task_ids, subject.root_task_id)
    if subject.message:
        add_message(conn, graph, view, subject, subject.message)
    if subject.artifact and not subject.root_task_id:
        add_lone_artifact(graph, subject.artifact, space_node)
    return {
        "compliance_view": view.sees_everything,
        "space_id": subject.space_id,
        "epoch": subject.epoch,
        "nodes": graph.nodes,
        "edges": graph.edges,
        "labels": list(graph.labels.values()) if view.sees_everything else None,
    }
