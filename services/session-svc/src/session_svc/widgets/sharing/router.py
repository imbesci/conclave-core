"""Sharing a widget from somebody's Home.

* Its look: the block, the size and the shape. That names no data source, record or field, so it needs no approval.
  Whoever gets it fills in what it shows.
* The whole widget: the question it asks as well. A second person who holds `widgets.approve` checks it first. Temporal
  looks after the request (`supervise`): reminders, and an end when nobody decides.

Neither carries figures, and neither opens any. A widget that was added from a share is its new owner's: it reads with their
access, and shows them only what they may see. What a share can't do, checked whenever somebody opens it:
* It never crosses an ethical wall between the two people.
* A widget an agent wrote from restricted reads opens only for people who may read those (`label_ids`).
"""

from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.approvals.stage_approval import WINDOW_OVER, advance_stage_decision, window_over
from session_svc.calculators.library.access import require_active_human
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.governance.content_guard.checking import check_text_dlp_global
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_widget_share
from session_svc.pages.access import viewer_targets
from session_svc.pages.sharing import _target_names
from session_svc.spaces.membership.acting_for import act_as
from session_svc.widgets.board import _own
from session_svc.widgets.sharing.notices import _ask_approvers, _tell_named, _words
from session_svc.widgets.sharing.rules import (
    _digest,
    _shared_with,
    can_decide_widget_share,
    check_targets,
    layout_of,
)
from session_svc.widgets.sharing.schemas import (
    APPROVE_STAGE,
    BLOCK_NAMES,
    NOT_FOUND,
    ActorIn,
    DecisionIn,
    WidgetShareIn,
)
from session_svc.widgets.sharing.shares import _end, _expire, _lock, _out, _tell_owner, pending_for
from session_svc.widgets.spec import WidgetSpec
from session_svc.widgets.storage import _require, add_widget


def build_widget_shares_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/widget-shares")
    def shared_with_me(viewer: str, share_id: str | None = None, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        """What others have shared with this person, to add to their own Home: the latest, or the one a link names."""
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            _require(conn, viewer)
            return [_out(conn, s, content=True) for s in _shared_with(conn, viewer, share_id)]

    @router.get("/v1/widget-shares/targets")
    def targets(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Teams a person can name. Only their own: a group's name can give a deal away."""
        with db.tx() as conn:
            _require(conn, viewer)
            named = [t for t in viewer_targets(conn, viewer) if t != "firm" and not t.startswith("user:")]
            return {
                "targets": [
                    *_target_names(conn, ["firm"]),
                    *sorted(_target_names(conn, named), key=lambda t: t["name"].lower()),
                ]
            }

    @router.get("/v1/widget-shares/to-check")
    def to_check(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            return pending_for(conn, viewer)

    @router.get("/v1/widgets/{widget_id}/shares")
    def of_widget(widget_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            _require(conn, viewer)
            _own(conn, widget_id, viewer)
            rows = conn.execute(
                "select * from widget_share where widget_id = %s order by created_at desc limit 50",
                (widget_id,),
            ).fetchall()
            return [_out(conn, dict(r)) for r in rows]

    @router.post("/v1/widgets/{widget_id}/shares", status_code=201)
    def share(widget_id: str, body: WidgetShareIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require(conn, body.actor)
            was = _own(conn, widget_id, body.actor)
            if was["spec"]["type"] != "data":
                raise HTTPException(
                    422, "this widget lists your own items, so there is nothing in it to share"
                )
            if not label_set_readable(was["label_ids"], viewer_permitted(conn, body.actor)):
                raise HTTPException(404, "widget not found")
            spec = WidgetSpec.model_validate(was["spec"])
            whole = body.kind == "connected"
            if whole:
                title, labels = was["title"], was["label_ids"]
                content = {
                    "title": title,
                    "spec": was["spec"],
                    "size": was["size"],
                    "refresh_minutes": was["refresh_minutes"],
                }
            else:
                title, labels = BLOCK_NAMES[spec.block or "table"], []
                content = layout_of(spec, was["size"], was["refresh_minutes"])
            check_targets(conn, body.actor, body.targets, labels)
            texts = [body.reason.strip(), *([json.dumps(content, ensure_ascii=False)] if whole else [])]
            if hit := _scan_inline_dlp(conn, *texts):
                raise HTTPException(400, f"sharing blocked by data loss prevention policy ({hit})")
            check_text_dlp_global(conn, texts=texts, actor=body.actor)
            if (
                whole
                and conn.execute(
                    "select 1 from widget_share where widget_id = %s and status = 'pending'", (widget_id,)
                ).fetchone()
            ):
                raise HTTPException(
                    409, "a request to share this widget is already waiting; withdraw it first"
                )
            act_as(conn, body.actor)
            row = dict(
                conn.execute(
                    """insert into widget_share (share_id, widget_id, kind, title, content, content_sha256, label_ids, targets, reason,
                                             requested_by, stages, status)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
                    (
                        new_id("wgs"),
                        widget_id,
                        body.kind,
                        title,
                        json.dumps(content),
                        _digest(title, content),
                        labels,
                        body.targets,
                        body.reason.strip(),
                        body.actor,
                        json.dumps([{**APPROVE_STAGE, "status": "pending"}] if whole else []),
                        "pending" if whole else "approved",
                    ),
                ).fetchone()
            )
            if not whole:
                _tell_named(conn, row)
            elif not _ask_approvers(conn, row):
                raise HTTPException(
                    409,
                    "Nobody else here can approve this widget, so it can't be shared. You can still share its look.",
                )
            return _out(conn, row)

    @router.post("/v1/widget-shares/{share_id}/add", status_code=201)
    def add(share_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Put a shared widget on one's own Home. From then on it is theirs and reads with their access."""
        with db.tx() as conn:
            _require(conn, body.actor)
            found = _shared_with(conn, body.actor, share_id)
            if not found or found[0]["kind"] != "connected":
                raise HTTPException(404, NOT_FOUND)
            c = found[0]["content"]
            return {
                "widget_id": add_widget(
                    conn,
                    body.actor,
                    title=c["title"],
                    spec=WidgetSpec.model_validate(c["spec"]),
                    size=c["size"],
                    refresh_minutes=c["refresh_minutes"],
                    label_ids=found[0]["label_ids"],
                )
            }

    @router.post("/v1/widget-shares/{share_id}/decide")
    def decide(share_id: str, body: DecisionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.principal_id)
            late = _lock(conn, share_id)
            expired = late["status"] == "pending" and window_over(late, late["ttl_hours"])
            if expired:
                _expire(conn, late)
        if expired:
            raise HTTPException(409, WINDOW_OVER)
        with db.tx() as conn:
            share = _lock(conn, share_id)
            ok, why = can_decide_widget_share(conn, share, body.principal_id)
            if not ok:
                raise HTTPException(
                    409 if share["status"] != "pending" else 403, why or "you can't decide this"
                )
            if body.allow:
                if body.reviewed_sha256 != share["content_sha256"]:
                    raise HTTPException(409, "open it and check it first")
                require_active_human(conn, share["requested_by"])
                if not label_set_readable(share["label_ids"], viewer_permitted(conn, share["requested_by"])):
                    raise HTTPException(409, "its owner may no longer read what it was made from")
            reason = body.reason.strip()
            check_text_dlp_global(conn, texts=[reason], actor=body.principal_id)
            act_as(conn, body.principal_id)
            stages, _outcome, idx = advance_stage_decision(
                share["stages"],
                share["current_stage"],
                principal_id=body.principal_id,
                allow=body.allow,
                reason=reason or None,
            )
            if body.allow and share["board_id"]:
                for old in conn.execute(
                    "select * from widget_share where board_id = %s and status = 'approved' for update",
                    (share["board_id"],),
                ).fetchall():
                    _end(conn, dict(old), "revoked", "Replaced by a newer version", by=share["requested_by"])
            done = dict(
                conn.execute(
                    """update widget_share set status = %s, stages = %s::jsonb, current_stage = %s, decision_reason = %s,
                     decided_by = %s, decided_at = now(), updated_at = now() where share_id = %s returning *""",
                    (
                        "approved" if body.allow else "declined",
                        json.dumps(stages),
                        idx,
                        reason,
                        body.principal_id,
                        share_id,
                    ),
                ).fetchone()
            )
            said = f"{principal_name(conn, body.principal_id)} {'approved' if body.allow else 'declined'} it.{f' {reason}' if reason else ''}"
            settle_widget_share(conn, share_id, said, notify_users=(body.principal_id,))
            _tell_owner(
                conn, done, f"Your {_words(done)[0]} {'is' if body.allow else 'was not'} shared", said
            )
            if body.allow:
                _tell_named(conn, done)
            return _out(conn, done)

    @router.post("/v1/widget-shares/{share_id}/end")
    def end(share_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Withdraw a request that waits, or stop sharing: by its owner, or whoever approved it. Widgets already added stay."""
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            share = _lock(conn, share_id)
            if body.actor not in (share["requested_by"], share["decided_by"]):
                raise HTTPException(404, "request not found")
            if share["status"] not in ("pending", "approved"):
                raise HTTPException(409, f"this share is already {share['status']}")
            act_as(conn, body.actor)
            live = share["status"] == "approved"
            why = f"{'Taken back' if live else 'Withdrawn'} by {principal_name(conn, body.actor)}"
            if live and share["board_id"]:
                for new in conn.execute(
                    "select * from widget_share where board_id = %s and status = 'pending' for update",
                    (share["board_id"],),
                ).fetchall():
                    _end(conn, dict(new), "cancelled", why, by=body.actor)
            return _out(conn, _end(conn, share, "revoked" if live else "cancelled", why, by=body.actor))

    return router
