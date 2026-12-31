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

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from session_svc.access.viewer_access import require_active_principal
from session_svc.approvals.stage_approval import (
    WINDOW_OVER,
    advance_stage_decision,
    can_decide_staged_request,
    resolve_target_principals,
    window_over,
)
from session_svc.calculators.library import require_active_human
from session_svc.documents.artifacts_api import _scan_inline_dlp
from session_svc.features.features import is_feature_enabled
from session_svc.governance.content_guard import check_text_dlp_global
from session_svc.memory.engine import member_divisions, share_barriers_compatible
from session_svc.notifications.event_notices import principal_name, settle_widget_share
from session_svc.notifications.notify import notify
from session_svc.pages.pages_api import ShareIn, _target_names, _target_words, viewer_targets
from session_svc.spaces.membership import act_as
from session_svc.tasks.supervised import supervise
from session_svc.widgets.widgets_api import FEATURE, WidgetSpec, _own, _require, add_widget

APPROVE_STAGE = {"kind": "permission", "id": "widgets.approve", "label": "Widget approver"}
NOT_FOUND = "this isn't shared with you any more"
OWN = "somebody else has to check your own widget"
BLOCK_NAMES = {
    "number": "Number",
    "table": "Table",
    "bar": "Bar chart",
    "line": "Line chart",
    "donut": "Donut chart",
}


class WidgetShareIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    kind: Literal["layout", "connected"]
    targets: list[str] = Field(min_length=1, max_length=20)
    reason: str = Field(default="", max_length=500)

    _clean = field_validator("targets")(ShareIn._clean.__func__)


class DecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reviewed_sha256: str = Field(default="", max_length=80)
    reason: str = Field(default="", max_length=500)


class ActorIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)


def layout_of(spec: WidgetSpec, size: str, refresh_minutes: int) -> dict[str, Any]:
    """How a widget looks, without a word of what it shows: no records, fields, conditions, column names or title."""
    q = spec.query
    assert q and spec.block
    return {
        "block": spec.block,
        "size": size,
        "refresh_minutes": refresh_minutes,
        "figures": len(spec.columns()),
        "groups": len(q.group_by),
        "limit": q.limit,
        "series_by": q.series_by,
        "last_days": q.last_days,
        "compare_days": q.compare_days,
    }


def check_targets(conn, owner: str, targets: list[str], labels: list[int]) -> None:
    allowed = set(viewer_targets(conn, owner))
    for t in targets:
        who, _sep, tid = t.partition(":")
        if who == "user":
            known = conn.execute(
                "select 1 from principal where principal_id = %s and active and not is_service", (tid,)
            ).fetchone()
            if (
                not known
                or tid == owner
                or not _opens(conn, {"requested_by": owner, "label_ids": labels}, tid)
            ):
                raise HTTPException(422, "this can't be shared with everyone you picked")
        elif t not in allowed:
            raise HTTPException(422, "you can only share with teams you belong to, or with the whole firm")


def _digest(title: str, content: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([title, content], sort_keys=True).encode()).hexdigest()


def _opens(conn, share: dict[str, Any], viewer: str) -> bool:
    return share_barriers_compatible(conn, share["requested_by"], viewer) and label_set_readable(
        share["label_ids"], viewer_permitted(conn, viewer)
    )


def _shared_with(conn, viewer: str, share_id: str | None = None) -> list[dict[str, Any]]:
    rows = conn.execute(
        """select * from widget_share where status = 'approved' and kind <> 'board' and requested_by <> %s and targets && %s::text[]
             and (%s::text is null or share_id = %s) order by created_at desc limit 100""",
        (viewer, viewer_targets(conn, viewer), share_id, share_id),
    ).fetchall()
    return [dict(r) for r in rows if _opens(conn, r, viewer)]


def can_decide_widget_share(conn, share: dict[str, Any], person: str) -> tuple[bool, str | None]:
    """A second person who holds `widgets.approve` for one of the owner's divisions, or for the whole firm."""
    if person == share["requested_by"]:
        return False, OWN
    why: str | None = None
    for division in [*sorted(member_divisions(conn, share["requested_by"])), None]:
        ok, why = can_decide_staged_request(conn, share, person, division_id=division, self_deny_msg=OWN)
        if ok:
            break
    else:
        return False, why
    return (True, None) if _opens(conn, share, person) else (False, "you can't read what this was made from")


def _words(share: dict[str, Any]) -> tuple[str, str]:
    """What it is called, and where it is."""
    return (
        ("board", f"/board/{share['board_id']}")
        if share["kind"] == "board"
        else ("widget", f"/board#{share['widget_id']}")
    )


def _ask_approvers(conn, share: dict[str, Any], *, reminder: bool = False) -> list[str]:
    people: set[str] = set()
    for division in [*member_divisions(conn, share["requested_by"]), None]:
        people.update(resolve_target_principals(conn, APPROVE_STAGE, division_id=division))
    able = [p for p in sorted(people) if can_decide_widget_share(conn, share, p)[0]]
    when, what = datetime.now(UTC).strftime("%Y%m%d%H"), _words(share)[0]
    notify(
        conn,
        able,
        kind="widget.approval_requested",
        severity="action",
        title=f"{'Reminder: ' if reminder else ''}Check a {what} before it is shared: {share['title']}",
        safe_title=f"A {what} is waiting for your check before it is shared",
        body=f"{principal_name(conn, share['requested_by'])} wants to share it with {_target_words(conn, share['targets'])}.",
        link="/inbox",
        label_ids=share["label_ids"],
        dedupe_key=f"widget_share:{share['share_id']}:{when if reminder else 'first'}",
        source={"widget_share_id": share["share_id"], "stage": int(share["current_stage"]) + 1},
    )
    return able


def _tell_named(conn, share: dict[str, Any]) -> None:
    """Only people who were named: a whole team finds it on Home. No title, as a notification can't check it."""
    named = [t.removeprefix("user:") for t in share["targets"] if t.startswith("user:")]
    what, where = _words(share)
    board = share["board_id"]
    notify(
        conn,
        [p for p in named if _opens(conn, share | ({"label_ids": []} if board else {}), p)],
        kind="widget.shared",
        title=f"{principal_name(conn, share['requested_by'])} shared a {what} with you",
        link=where if board else f"/board#{share['share_id']}",
        dedupe_key=f"widget_shared:{board or share['share_id']}",
        source={"share_id": share["share_id"]},
    )


def _out(conn, share: dict[str, Any], *, content: bool = False) -> dict[str, Any]:
    keep = (
        "share_id", "widget_id", "board_id", "kind", "title", "content_sha256", "reason", "requested_by", "status", "decision_reason",
        "decided_by", "decided_at", "created_at",
    )  # fmt: skip
    out = {k: share[k] for k in keep}
    out["targets"] = _target_names(conn, share["targets"])
    out["requested_by_name"] = principal_name(conn, share["requested_by"])
    out["decided_by_name"] = principal_name(conn, share["decided_by"]) if share["decided_by"] else ""
    if content:
        out["content"] = share["content"]
    return out


def _lock(conn, share_id: str) -> dict[str, Any]:
    peek = conn.execute("select board_id from widget_share where share_id = %s", (share_id,)).fetchone()
    if peek and peek["board_id"]:
        conn.execute(
            "select pg_advisory_xact_lock(hashtextextended('team_board:' || %s, 0))", (peek["board_id"],)
        )
    row = conn.execute("select * from widget_share where share_id = %s for update", (share_id,)).fetchone()
    if not row:
        raise HTTPException(404, "request not found")
    return dict(row)


def _end(conn, share: dict[str, Any], status: str, why: str, *, by: str | None = None) -> dict[str, Any]:
    row = conn.execute(
        """update widget_share set status = %s, decision_reason = %s, ended_by = %s, updated_at = now()
           where share_id = %s returning *""",
        (status, why, by, share["share_id"]),
    ).fetchone()
    conn.execute("delete from widget where share_id = %s", (share["share_id"],))
    settle_widget_share(conn, share["share_id"], why)
    return dict(row)


def _expire(conn, share: dict[str, Any]) -> None:
    _end(conn, share, "expired", "Nobody decided in time")
    _tell_owner(
        conn,
        share,
        f"Nobody checked your {_words(share)[0]} in time",
        "It was not shared. You can ask again.",
    )


def _tell_owner(conn, share: dict[str, Any], what: str, body: str) -> None:
    kind, where = _words(share)
    if share["board_id"] and not _live(conn, share["board_id"]):
        where = "/board"
    notify(
        conn,
        [share["requested_by"]],
        kind="approval.decided",
        title=f"{what}: {share['title']}",
        safe_title=f"Your request to share a {kind} is over",
        body=body,
        link=where,
        dedupe_key=f"widget_share_dec:{share['share_id']}",
        label_ids=share["label_ids"],
        source={"widget_share_id": share["share_id"]},
    )


def end_for_widget(conn, widget_id: str, by: str) -> None:
    """Its owner takes the widget off their Home. The rows go with it, so what waits for a decision is settled first."""
    for s in conn.execute(
        "select * from widget_share where widget_id = %s and status in ('pending', 'approved') for update",
        (widget_id,),
    ).fetchall():
        _end(
            conn,
            dict(s),
            "revoked" if s["status"] == "approved" else "cancelled",
            "The widget was removed",
            by=by,
        )


def pending_for(conn, viewer: str) -> list[dict[str, Any]]:
    """The requests this person can decide now, with what they have to check, for the inbox."""
    if not is_feature_enabled(conn, FEATURE, viewer):
        return []
    rows = conn.execute(
        """select * from widget_share where status = 'pending' and requested_by <> %s
             and exists (select 1 from principal_permission where principal_id = %s and permission = 'widgets.approve')
           order by created_at desc limit 200""",
        (viewer, viewer),
    ).fetchall()
    return [
        _out(conn, dict(r), content=True)
        | ({"replaces": _live(conn, r["board_id"], viewer)} if r["board_id"] else {})
        for r in rows
        if can_decide_widget_share(conn, dict(r), viewer)[0]
    ]


def _live(conn, board_id: str, viewer: str | None = None) -> dict[str, Any] | None:
    """What people see of a board now, to compare a new version with. A widget `viewer` may not read is only counted."""
    row = conn.execute(
        "select * from widget_share where board_id = %s and status = 'approved'", (board_id,)
    ).fetchone()
    if not row:
        return None
    mine = viewer_permitted(conn, viewer) if viewer else set()
    widgets = [w for w in row["content"]["widgets"] if not viewer or label_set_readable(w["label_ids"], mine)]
    return {
        "title": row["title"],
        "content": {"widgets": widgets},
        "hidden": len(row["content"]["widgets"]) - len(widgets),
        "targets": _target_names(conn, row["targets"]),
    }


def _open_requests(conn) -> list[dict]:
    return conn.execute(
        "select share_id as id, status as rev from widget_share where status = 'pending' order by created_at"
    ).fetchall()


def tend_share(conn, share_id: str) -> float | None:
    """Remind, or end what ran out of time. Seconds until the next look, or None once it is decided."""
    row = conn.execute("select * from widget_share where share_id = %s for update", (share_id,)).fetchone()
    if not row or row["status"] != "pending":
        return None
    share, now = dict(row), datetime.now(UTC)
    if window_over(share, share["ttl_hours"]):
        _expire(conn, share)
        return None
    due = (share["reminded_at"] or share["created_at"]) + timedelta(hours=share["reminder_hours"])
    if due <= now:
        _ask_approvers(conn, share, reminder=True)
        conn.execute("update widget_share set reminded_at = now() where share_id = %s", (share_id,))
        due = now + timedelta(hours=share["reminder_hours"])
    end = share["created_at"] + timedelta(hours=share["ttl_hours"])
    return (min(due, end) - now).total_seconds() + 1


supervise("widget_share", open=_open_requests, tend=tend_share)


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
