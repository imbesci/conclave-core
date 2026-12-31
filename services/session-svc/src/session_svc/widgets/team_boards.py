"""Team boards: several widgets that people open together, next to their own Home.

* A board is made of widgets from its owner's Home. Every version is checked by a second person before anybody sees it: it
  is a `widget_share` of kind `board`, so the approval, the reminders and the end are those of `widgets.sharing`.
* No figures are shared, and a board opens none. Whoever opens it gets a copy of its widgets, which read with that person's
  own access (`widgets.board`). Two people can see different figures on the same board.
* A widget an agent wrote from restricted reads is left out for people who may not read those.
"""

from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.governance.content_guard.checking import check_text_dlp_global
from session_svc.memory.sharing_barriers import share_barriers_compatible
from session_svc.notifications.event_notices.common import principal_name
from session_svc.pages.access import viewer_targets
from session_svc.pages.schemas import ShareIn
from session_svc.pages.sharing import _target_names
from session_svc.spaces.membership.acting_for import act_as
from session_svc.widgets.board import _board
from session_svc.widgets.schemas import _title
from session_svc.widgets.sharing.notices import _ask_approvers
from session_svc.widgets.sharing.rules import _digest, check_targets
from session_svc.widgets.sharing.schemas import APPROVE_STAGE, ActorIn
from session_svc.widgets.sharing.shares import _out
from session_svc.widgets.spec import WidgetSpec
from session_svc.widgets.storage import _insert, _one_at_a_time, _require, add_widget

MAX_ON_BOARD = 20
MAX_BOARDS = 20
NOT_FOUND = "this board isn't shared with you, or not any more"


class BoardIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=80)
    widget_ids: list[str] = Field(min_length=1, max_length=MAX_ON_BOARD)
    targets: list[str] = Field(min_length=1, max_length=20)
    reason: str = Field(default="", max_length=500)

    _name = field_validator("title")(_title)
    _clean = field_validator("targets")(ShareIn._clean.__func__)


def _open_to(conn, viewer: str, board_id: str | None = None) -> list[dict[str, Any]]:
    """The boards people can see now: their own, and those shared with them. Never across an ethical wall."""
    rows = conn.execute(
        """select * from widget_share where kind = 'board' and status = 'approved'
             and (requested_by = %s or targets && %s::text[]) and (%s::text is null or board_id = %s)
           order by lower(title), board_id limit 100""",
        (viewer, viewer_targets(conn, viewer), board_id, board_id),
    ).fetchall()
    return [
        dict(r)
        for r in rows
        if r["requested_by"] == viewer or share_barriers_compatible(conn, r["requested_by"], viewer)
    ]


def boards_named(conn, viewer: str, widget_ids: list[str]) -> list[str]:
    """The versions of team boards these widgets are on, if this person may still open them."""
    on = conn.execute(
        """select distinct s.share_id, s.board_id from widget w join widget_share s using (share_id)
           where w.owner_id = %s and w.widget_id = any(%s)""",
        (viewer, widget_ids),
    ).fetchall()
    return [
        r["share_id"]
        for r in on
        if any(s["share_id"] == r["share_id"] for s in _open_to(conn, viewer, r["board_id"]))
    ]


def _copy(conn, viewer: str, share: dict[str, Any]) -> None:
    """Give this person their copies of the board's widgets, once for each version."""
    _one_at_a_time(conn, viewer)
    if conn.execute(
        "select 1 from widget where owner_id = %s and share_id = %s", (viewer, share["share_id"])
    ).fetchone():
        return
    if not conn.execute(
        "select 1 from widget_share where share_id = %s and status = 'approved' for share",
        (share["share_id"],),
    ).fetchone():
        raise HTTPException(404, NOT_FOUND)
    for i, w in enumerate(share["content"]["widgets"]):
        _insert(
            conn,
            viewer,
            title=w["title"],
            spec=w["spec"],
            size=w["size"],
            position=i,
            refresh_minutes=w["refresh_minutes"],
            label_ids=w["label_ids"],
            share_id=share["share_id"],
        )


def _waiting(conn, owner: str) -> dict[str, dict[str, Any]]:
    rows = conn.execute(
        "select * from widget_share where kind = 'board' and status = 'pending' and requested_by = %s order by created_at",
        (owner,),
    ).fetchall()
    return {r["board_id"]: dict(r) for r in rows}


def _ask(db: Database, body: BoardIn, board_id: str | None) -> dict[str, Any]:
    """Ask for a new board, or a new version of one, to be checked."""
    with db.tx() as conn:
        _require(conn, body.actor)
        _one_at_a_time(conn, body.actor)
        boards = {
            r["board_id"]: dict(r)
            for r in conn.execute(
                """select * from widget_share where kind = 'board' and requested_by = %s and status in ('pending', 'approved')
               order by (status = 'approved')""",
                (body.actor,),
            ).fetchall()
        }
        if board_id and board_id not in boards:
            raise HTTPException(404, NOT_FOUND)
        if not board_id and len(boards) >= MAX_BOARDS:
            raise HTTPException(409, f"you can share up to {MAX_BOARDS} boards; stop sharing one first")
        if board_id in _waiting(conn, body.actor):
            raise HTTPException(409, "a change to this board is already waiting; withdraw it first")
        mine = viewer_permitted(conn, body.actor)
        home = {
            r["widget_id"]: r
            for r in conn.execute(
                "select * from widget where owner_id = %s and share_id is null", (body.actor,)
            ).fetchall()
            if label_set_readable(r["label_ids"], mine)
        }
        now = {w["source"]: w for w in boards[board_id]["content"]["widgets"]} if board_id else {}
        widgets = []
        for i in dict.fromkeys(body.widget_ids):
            if w := home.get(i):
                if w["spec"]["type"] != "data":
                    raise HTTPException(
                        422, f"“{w['title']}” lists your own items, so it can't go on a team board"
                    )
                widgets.append(
                    {
                        "source": i,
                        **{k: w[k] for k in ("title", "spec", "size", "refresh_minutes", "label_ids")},
                    }
                )
            elif i in now:
                widgets.append(now[i])
            else:
                raise HTTPException(404, "widget not found")
        labels = sorted({label for w in widgets for label in w["label_ids"]})
        if not label_set_readable(labels, mine):
            raise HTTPException(409, "you may no longer read what one of these widgets was made from")
        check_targets(conn, body.actor, body.targets, [])
        content, reason = {"widgets": widgets}, body.reason.strip()
        texts = [reason, body.title, json.dumps(content, ensure_ascii=False)]
        if hit := _scan_inline_dlp(conn, *texts):
            raise HTTPException(400, f"sharing blocked by data loss prevention policy ({hit})")
        check_text_dlp_global(conn, texts=texts, actor=body.actor)
        act_as(conn, body.actor)
        row = dict(
            conn.execute(
                """insert into widget_share (share_id, board_id, kind, title, content, content_sha256, label_ids, targets, reason,
                                         requested_by, stages, status)
               values (%s, %s, 'board', %s, %s, %s, %s, %s, %s, %s, %s, 'pending') returning *""",
                (
                    new_id("wgs"),
                    board_id or new_id("tb"),
                    body.title,
                    json.dumps(content),
                    _digest(body.title, content),
                    labels,
                    body.targets,
                    reason,
                    body.actor,
                    json.dumps([{**APPROVE_STAGE, "status": "pending"}]),
                ),
            ).fetchone()
        )
        if not _ask_approvers(conn, row):
            raise HTTPException(409, "Nobody else here can check this board, so it can't be shared.")
        return _out(conn, row)


def build_team_boards_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/boards")
    def boards(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        """The boards next to a person's own Home. One that nobody has checked yet is there for its owner only."""
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            _require(conn, viewer)
            live = _open_to(conn, viewer)
            new = [s for b, s in _waiting(conn, viewer).items() if b not in {s["board_id"] for s in live}]
            return [
                {"board_id": s["board_id"], "title": s["title"], "live": s["status"] == "approved"}
                for s in [*live, *new]
            ]

    @router.post("/v1/boards", status_code=201)
    def create(body: BoardIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        return _ask(db, body, None)

    @router.get("/v1/boards/{board_id}")
    def one(board_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            live, waiting = _open_to(conn, viewer, board_id), _waiting(conn, viewer).get(board_id)
            if not live and not waiting:
                raise HTTPException(404, NOT_FOUND)
            share = live[0] if live else waiting
            assert share
            if live:
                _copy(conn, viewer, share)
            own = share["requested_by"] == viewer
            shown = _board(conn, viewer, share["share_id"])["widgets"] if live else []
            return {
                "board_id": board_id,
                "title": share["title"],
                "live": bool(live),
                "is_owner": own,
                "owner_name": principal_name(conn, share["requested_by"]),
                "widgets": shown,
                "left_out": len(share["content"]["widgets"]) - len(shown) if live else 0,
                "share_id": share["share_id"]
                if live and viewer in (share["requested_by"], share["decided_by"])
                else None,
                "targets": _target_names(conn, share["targets"]) if own else [],
                "sources": [{k: w[k] for k in ("source", "title")} for w in share["content"]["widgets"]]
                if own
                else [],
                "waiting": _out(conn, waiting) if waiting else None,
            }

    @router.post("/v1/boards/{board_id}", status_code=201)
    def change(board_id: str, body: BoardIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """A new version. What people see now stays until somebody has checked it."""
        return _ask(db, body, board_id)

    @router.post("/v1/boards/{board_id}/widgets/{widget_id}/add", status_code=201)
    def keep(board_id: str, widget_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Put one of a board's widgets on one's own Home, where it can be changed."""
        with db.tx() as conn:
            _require(conn, body.actor)
            live = _open_to(conn, body.actor, board_id)
            w = (
                live
                and conn.execute(
                    "select * from widget where widget_id = %s and owner_id = %s and share_id = %s",
                    (widget_id, body.actor, live[0]["share_id"]),
                ).fetchone()
            )
            if not w or not label_set_readable(w["label_ids"], viewer_permitted(conn, body.actor)):
                raise HTTPException(404, "widget not found")
            return {
                "widget_id": add_widget(
                    conn,
                    body.actor,
                    title=w["title"],
                    spec=WidgetSpec.model_validate(w["spec"]),
                    size=w["size"],
                    refresh_minutes=w["refresh_minutes"],
                    label_ids=w["label_ids"],
                )
            }

    return router
