"""policy-svc: the label catalog and the flow check, for services outside core.

Data servers intern labels at ingestion; the actions server asks whether content may reach its recipients.
"""

from __future__ import annotations

import logging

from conclave_db import Database
from conclave_labels import Audience, Label, permitted_label_ids, plabels_hash
from conclave_policy import effective_platform_label_mode, flow_allowed, intern_label, load_catalog
from conclave_policy.scope import groups_of_many
from conclave_service import ServiceCaller, create_app
from conclave_telemetry import bind_log_context, log_event
from fastapi import HTTPException
from pydantic import BaseModel, Field

log = logging.getLogger("conclave.policy")
app = create_app("policy-svc", ready=lambda: db.check())
db = Database()


class LabelIn(BaseModel):
    all_of: list[str] = Field(default_factory=list)
    any_of: list[str] = Field(default_factory=list)
    none_of: list[str] = Field(default_factory=list)


class FlowCheckIn(BaseModel):
    label_ids: list[int]
    readers: list[str]


class PermittedIn(BaseModel):
    readers: list[str] | None = None
    declared: list[list[str]] | None = None


def _validate_none_of_groups(conn, none_of: list[str]) -> None:
    clean = sorted({g.strip() for g in none_of if g and g.strip()})
    if not clean:
        return
    known = {
        r["group_id"]
        for r in conn.execute("select group_id from acg_group where group_id = any(%s)", (clean,)).fetchall()
    }
    unknown = [g for g in clean if g not in known]
    if unknown:
        raise HTTPException(400, "unknown exclusion group")


@app.post("/v1/labels:intern")
def intern(body: LabelIn, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        _validate_none_of_groups(conn, body.none_of)
        return {"label_id": intern_label(conn, Label.of(body.all_of, body.any_of, body.none_of))}


@app.post("/v1/labels:intern-batch")
def intern_batch(body: list[LabelIn], _=ServiceCaller) -> dict:
    with db.tx() as conn:
        for b in body:
            _validate_none_of_groups(conn, b.none_of)
        return {"label_ids": [intern_label(conn, Label.of(b.all_of, b.any_of, b.none_of)) for b in body]}


@app.get("/v1/labels/{label_id}")
def get_label(label_id: int, _=ServiceCaller) -> dict:
    row = db.one("select label_id, all_of, any_of, none_of from label where label_id = %s", label_id)
    if not row:
        raise HTTPException(404, "not found")
    return row


@app.post("/v1/flow-check")
def flow_check(body: FlowCheckIn, _=ServiceCaller) -> dict:
    if not body.readers:
        allowed = False
    elif not body.label_ids:
        allowed = True
    else:
        with db.readonly() as conn:
            allowed = flow_allowed(conn, body.label_ids, body.readers)
    bind_log_context(decision="allowed" if allowed else "denied")
    if not allowed:
        log_event(
            log,
            logging.WARNING,
            "policy.flow_denied",
            "flow check denied",
            label_count=len(body.label_ids),
            reader_count=len(body.readers),
        )
    return {"allowed": allowed}


@app.post("/v1/permitted")
def permitted(body: PermittedIn, _=ServiceCaller) -> dict:
    with db.readonly() as conn:
        catalog = load_catalog(conn)
        mode = effective_platform_label_mode(conn)
        if body.declared is not None:
            audience = Audience.declared(body.declared, mode)
        elif body.readers:
            by_reader = groups_of_many(conn, body.readers)
            audience = Audience.participants([by_reader[r] for r in body.readers], mode)
        else:
            raise HTTPException(400, "give readers or declared")
        ids = sorted(permitted_label_ids(catalog, audience))
    return {"label_ids": ids, "plabels_hash": plabels_hash(ids)}
