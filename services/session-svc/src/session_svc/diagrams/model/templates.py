from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.compiling import compile_semantic_spec
from session_svc.diagrams.model.describing import summarize_semantic

_TEMPLATES: list[dict[str, Any]] = [
    {
        "template_id": "blank",
        "title": "Blank canvas",
        "description": "Start from a clean whiteboard ready for live human + agent co-editing.",
        "category": "General",
        "spec": {"title": "Untitled diagram", "description": "", "nodes": [], "edges": [], "layout": "lr"},
    },
    {
        "template_id": "system-architecture",
        "title": "System Architecture",
        "description": "Layered client, gateway, services, and data-plane architecture diagram.",
        "category": "Architecture",
        "spec": {
            "title": "System Architecture",
            "description": "Client, edge API, control plane, and storage layers.",
            "layout": "lr",
            "nodes": [
                {"id": "clients", "type": "rectangle", "label": "Web & Mobile\nClients", "color": "blue"},
                {"id": "edge", "type": "rectangle", "label": "Edge API &\nAuth Gateway", "color": "indigo"},
                {"id": "core", "type": "rectangle", "label": "Core Control\nPlane", "color": "green"},
                {
                    "id": "workers",
                    "type": "rectangle",
                    "label": "Async Workers &\nAgent Runtime",
                    "color": "purple",
                },
                {"id": "db", "type": "ellipse", "label": "PostgreSQL\n(RLS + Audit)", "color": "amber"},
                {
                    "id": "storage",
                    "type": "ellipse",
                    "label": "Object Storage\n(Artifacts)",
                    "color": "slate",
                },
            ],
            "edges": [
                {"from": "clients", "to": "edge", "label": "HTTPS / WS"},
                {"from": "edge", "to": "core", "label": "Service JWT"},
                {"from": "edge", "to": "workers", "label": "Start runs"},
                {"from": "core", "to": "db", "label": "SQL + LISTEN"},
                {"from": "workers", "to": "core", "label": "Scoped tokens"},
                {"from": "workers", "to": "storage", "label": "Signed artifacts"},
            ],
        },
    },
    {
        "template_id": "decision-flow",
        "title": "Approval & Decision Flow",
        "description": "Review workflow with decision gates, escalation path, and sign-off.",
        "category": "Workflow",
        "spec": {
            "title": "Approval & Decision Flow",
            "description": "Standard review and compliance sign-off process.",
            "layout": "lr",
            "nodes": [
                {"id": "intake", "type": "ellipse", "label": "Draft Proposal", "color": "blue"},
                {
                    "id": "review",
                    "type": "rectangle",
                    "label": "Desk Review &\nEvidence Check",
                    "color": "slate",
                },
                {"id": "gate", "type": "diamond", "label": "Policy &\nRisk Pass?", "color": "amber"},
                {"id": "escalate", "type": "rectangle", "label": "Compliance\nSign-Off", "color": "rose"},
                {"id": "approved", "type": "ellipse", "label": "Approved &\nPublished", "color": "green"},
            ],
            "edges": [
                {"from": "intake", "to": "review", "label": "Submit"},
                {"from": "review", "to": "gate"},
                {"from": "gate", "to": "approved", "label": "Yes"},
                {"from": "gate", "to": "escalate", "label": "Exception"},
                {"from": "escalate", "to": "approved", "label": "Cleared"},
            ],
        },
    },
    {
        "template_id": "entity-structure",
        "title": "Entity & Capital Structure",
        "description": "Holding company, operating subsidiaries, and credit facility map.",
        "category": "Finance",
        "spec": {
            "title": "Entity & Capital Structure",
            "description": "Parent HoldCo, OpCo subsidiaries, and debt waterfall.",
            "layout": "tb",
            "nodes": [
                {
                    "id": "sponsor",
                    "type": "rectangle",
                    "label": "Equity Sponsor /\nShareholders",
                    "color": "slate",
                },
                {
                    "id": "holdco",
                    "type": "rectangle",
                    "label": "TopCo / HoldCo\n(Unsecured Notes)",
                    "color": "amber",
                },
                {"id": "opco_us", "type": "rectangle", "label": "US OpCo\n(Senior Secured)", "color": "blue"},
                {"id": "opco_eu", "type": "rectangle", "label": "EU OpCo\n(Guarantor)", "color": "blue"},
                {
                    "id": "revolver",
                    "type": "ellipse",
                    "label": "Revolving Credit\nFacility",
                    "color": "green",
                },
            ],
            "edges": [
                {"from": "sponsor", "to": "holdco", "label": "100% Equity"},
                {"from": "holdco", "to": "opco_us", "label": "100%"},
                {"from": "holdco", "to": "opco_eu", "label": "100%"},
                {"from": "opco_us", "to": "revolver", "label": "1st Lien"},
                {"from": "opco_eu", "to": "revolver", "label": "Guarantee"},
            ],
        },
    },
]


def list_templates() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for tpl in _TEMPLATES:
        spec = tpl["spec"]
        doc = compile_semantic_spec(
            title=spec["title"],
            description=spec["description"],
            nodes=spec["nodes"],
            edges=spec["edges"],
            layout=spec["layout"],
        )
        sem = summarize_semantic(doc)
        out.append(
            {
                "template_id": tpl["template_id"],
                "title": tpl["title"],
                "description": tpl["description"],
                "category": tpl["category"],
                "node_count": sem["node_count"],
                "edge_count": sem["edge_count"],
                "document": doc,
            }
        )
    return out


def get_template(template_id: str) -> dict[str, Any] | None:
    for tpl in _TEMPLATES:
        if tpl["template_id"] == template_id:
            spec = tpl["spec"]
            return {
                **tpl,
                "document": compile_semantic_spec(
                    title=spec["title"],
                    description=spec["description"],
                    nodes=spec["nodes"],
                    edges=spec["edges"],
                    layout=spec["layout"],
                ),
            }
    return None
