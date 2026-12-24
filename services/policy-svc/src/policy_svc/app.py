"""policy-svc: the label catalog and the flow check, for services outside core.

Data servers intern labels at ingestion; the actions server asks whether content may reach its recipients.
"""

from __future__ import annotations

from conclave_db import Database
from conclave_labels import Audience, Label, permitted_label_ids, plabels_hash
from conclave_policy import effective_platform_label_mode, flow_allowed, groups_of, intern_label, load_catalog
from conclave_service import ServiceCaller, create_app
from fastapi import HTTPException
from pydantic import BaseModel, Field

app = create_app("policy-svc", ready=lambda: db.check())
db = Database()


class LabelIn(BaseModel):
    all_of: list[str] = Field(default_factory=list)
    any_of: list[str] = Field(default_factory=list)


class FlowCheckIn(BaseModel):
    label_ids: list[int]
    readers: list[str]


class PermittedIn(BaseModel):
    readers: list[str] | None = None
    declared: list[list[str]] | None = None


@app.post("/v1/labels:intern")
def intern(body: LabelIn, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        return {"label_id": intern_label(conn, Label.of(body.all_of, body.any_of))}


@app.post("/v1/labels:intern-batch")
def intern_batch(body: list[LabelIn], _=ServiceCaller) -> dict:
    with db.tx() as conn:
        return {"label_ids": [intern_label(conn, Label.of(b.all_of, b.any_of)) for b in body]}


@app.get("/v1/labels/{label_id}")
def get_label(label_id: int, _=ServiceCaller) -> dict:
    row = db.one("select label_id, all_of, any_of from label where label_id = %s", label_id)
    if not row:
        raise HTTPException(404, "not found")
    return row


@app.post("/v1/flow-check")
def flow_check(body: FlowCheckIn, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        return {"allowed": flow_allowed(conn, body.label_ids, body.readers)}


@app.post("/v1/permitted")
def permitted(body: PermittedIn, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        catalog = load_catalog(conn)
        mode = effective_platform_label_mode(conn)
        if body.declared is not None:
            audience = Audience.declared(body.declared, mode)
        elif body.readers:
            audience = Audience.participants([groups_of(conn, r) for r in body.readers], mode)
        else:
            raise HTTPException(400, "give readers or declared")
        ids = sorted(permitted_label_ids(catalog, audience))
    return {"label_ids": ids, "plabels_hash": plabels_hash(ids)}
