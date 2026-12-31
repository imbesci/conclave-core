"""Two more ways to get a widget besides the editor: from an answer, and by asking an agent.

* From an answer: the warehouse keeps each question it was asked in the read log. ``/v1/widget-drafts`` turns those behind an
  answer into drafts, for whoever may open that answer's sources. The person looks one over in the editor and saves it there.
* By an agent: ``widgets.add`` and ``widgets.update`` change the board of the person the agent works for, and nobody else's.

Either way the widget is the same recipe the editor makes, read again with its owner's own access. An agent writes the title
and the question, which can give away what it has read, so its widgets keep those labels (``label_ids``).
"""

from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import log_reads
from session_svc.platform_tools.task_access import is_alone
from session_svc.spaces.membership.acting_for import act_as
from session_svc.verification.citations.evidence import load_citation_evidence
from session_svc.verification.citations.task_sources import _task_sources
from session_svc.widgets.board import _own, widgets_of
from session_svc.widgets.making.acting import (
    AgentWidgetIn,
    AgentWidgetPatchIn,
    _acting,
    _agent_spec,
    _labels,
    _made,
)
from session_svc.widgets.making.drafting import draft_from
from session_svc.widgets.making.field_checks import MAX_DRAFTS, CantKeep
from session_svc.widgets.making.schemas import DraftsIn
from session_svc.widgets.spec import AgentsOrCoreCaller
from session_svc.widgets.storage import _require, add_widget, change_widget


def _drafts(body: DraftsIn, db: Database) -> dict[str, Any]:
    if bool(body.message_id) == bool(body.task_id):
        raise HTTPException(422, "give a message_id or a task_id")
    with db.tx() as conn:
        _require(conn, body.viewer)
        refs = [body.object_ref] if body.object_ref else []
        if not refs:
            run = conn.execute(
                "select root_task_id from task where task_id = coalesce(%s, (select task_id from message where message_id = %s))",
                (body.task_id, body.message_id),
            ).fetchone()
            refs = (
                [s["object_ref"] for s in _task_sources(conn, run["root_task_id"]) if s.get("widget")]
                if run
                else []
            )
    out = []
    for ref in refs:
        if len(out) == MAX_DRAFTS:
            break
        try:
            source = load_citation_evidence(
                db, "store1", ref, body.viewer, message_id=body.message_id, task_id=body.task_id
            )
        except HTTPException:
            if body.object_ref:
                raise
            continue
        evidence = source["evidence"]
        about = {"object_ref": ref, "about": str(evidence.get("plain_query") or source["title"])[:400]}
        if not isinstance(evidence.get("query"), dict):
            out.append(
                {
                    **about,
                    "problem": "This answer is from before widgets could be made from one. Ask again to get one.",
                }
            )
            continue
        try:
            out.append({**about, **draft_from(evidence, source["read_at"])})
        except CantKeep as exc:
            out.append({**about, "problem": str(exc)})
    return {"drafts": out}


def _agent_list(task_id: str, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        task, space = _acting(conn, task_id, "widgets.list")
        if not is_alone(conn, space):
            raise HTTPException(
                403,
                "others are in this session, and Home is private. Ask the person to do this in a session of their own",
            )
        owner = task["requested_by"]
        mine = widgets_of(conn, owner, viewer_permitted(conn, owner))
        log_reads(
            conn,
            task,
            "conclave",
            [
                (
                    w["widget_id"],
                    w["label_ids"],
                    {"kind": "widget", "title": w["title"], "private_to_owner": owner},
                )
                for w in mine
                if w["label_ids"]
            ],
        )
        return {
            "widgets": [
                {
                    "widget_id": w["widget_id"],
                    "title": w["title"],
                    "size": w["size"],
                    "refresh_minutes": w["refresh_minutes"],
                    **w["spec"],
                }
                for w in mine
            ]
        }


def _agent_add(task_id: str, body: AgentWidgetIn, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        task, space = _acting(conn, task_id, "widgets.add")
        spec = _agent_spec(body)
        return _made(
            add_widget(
                conn,
                task["requested_by"],
                title=body.title,
                spec=spec,
                size=body.size,
                refresh_minutes=body.refresh_minutes,
                label_ids=_labels(conn, task, space, body.title, spec),
            )
        )


def _agent_change(task_id: str, widget_id: str, body: AgentWidgetPatchIn, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        task, space = _acting(conn, task_id, "widgets.update")
        act_as(conn, task["requested_by"])
        was = _own(conn, widget_id, task["requested_by"])
        asks = body.model_dump(include={"block", "query", "value", "labels", "percent"}, exclude_none=True)
        if asks and was["spec"]["type"] != "data":
            raise HTTPException(
                422, "this widget lists the person's own items, so only its title and size can change"
            )
        spec = _agent_spec(body, was["spec"]) if asks else None
        labels = _labels(conn, task, space, body.title, spec) if spec or body.title else None
        change_widget(
            conn,
            was,
            title=body.title,
            spec=spec,
            size=body.size,
            refresh_minutes=body.refresh_minutes,
            label_ids=labels,
        )
        return _made(widget_id)


def build_widget_making_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/widget-drafts")
    def drafts(body: DraftsIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """The questions behind an answer as widgets, or why one can't be. Whoever can't open a source doesn't hear of it."""
        return _drafts(body, db)

    @router.get("/v1/tasks/{task_id}/widgets")
    def agent_list(task_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`widgets.list`: what is on the person's Home. Theirs alone, so not where others would read the answer."""
        return _agent_list(task_id, db)

    @router.post("/v1/tasks/{task_id}/widgets", status_code=201)
    def agent_add(task_id: str, body: AgentWidgetIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`widgets.add`: one more widget on the Home of the person who asked."""
        return _agent_add(task_id, body, db)

    @router.post("/v1/tasks/{task_id}/widgets/{widget_id}")
    def agent_change(
        task_id: str, widget_id: str, body: AgentWidgetPatchIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """`widgets.update`: what is given replaces what the widget has. The rest stays."""
        return _agent_change(task_id, widget_id, body, db)

    return router
