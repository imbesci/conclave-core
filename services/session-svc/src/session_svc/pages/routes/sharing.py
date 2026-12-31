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
from session_svc.governance.content_guard.checking import check_text_dlp_global
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_page_share
from session_svc.notifications.notify import notify
from session_svc.pages.access import (
    _behind_a_wall,
    _page,
    _require_enabled,
    _share_opens,
    _through_session,
    _version,
    viewer_targets,
)
from session_svc.pages.schemas import APPROVE_STAGE, NOT_FOUND, ShareDecisionIn, ShareEndIn, ShareIn
from session_svc.pages.sharing import _ask_approvers, _end_share, _expire, _share_out, can_decide_page_share
from session_svc.pages.versions import _check_saved, _lock_share, pending_for
from session_svc.spaces.membership.acting_for import act_as


def add_sharing_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/pages/{page_id}/shares", status_code=201)
    def request_share(page_id: str, body: ShareIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            _require_enabled(conn, body.actor)
            page = _page(conn, page_id, lock=True)
            if page["owner_id"] != body.actor or page["archived_at"]:
                raise HTTPException(404, NOT_FOUND)
            ver = next(
                (v for v in _through_session(conn, page, body.actor) if v["version"] == body.version), None
            )
            if not ver:
                raise HTTPException(404, NOT_FOUND)
            allowed = set(viewer_targets(conn, body.actor))
            for t in body.targets:
                kind, _sep, tid = t.partition(":")
                if kind == "user":
                    known = conn.execute(
                        "select 1 from principal where principal_id = %s and active and not is_service",
                        (tid,),
                    ).fetchone()
                    if (
                        not known
                        or tid == body.actor
                        or _behind_a_wall(conn, body.actor, tid, ver["label_ids"])
                    ):
                        raise HTTPException(422, "this page can't be shared with everyone you picked")
                elif t not in allowed:
                    raise HTTPException(
                        422, "you can only share with teams you belong to, or with the whole firm"
                    )
            if conn.execute(
                """select 1 from message where space_id = %s and created_at <= %s
                     and (body ->> 'no_reshare' = 'true' or body ->> 'released' = 'true') limit 1""",
                (page["space_id"], ver["created_at"]),
            ).fetchone():
                raise HTTPException(
                    403,
                    "This session holds content that Compliance released to it alone, so its pages can't be shared further.",
                )
            _check_saved(conn, page_id)
            reason = body.reason.strip()
            check_text_dlp_global(conn, texts=[reason], actor=body.actor)
            if conn.execute(
                "select 1 from shared_page_share where page_id = %s and status = 'pending' limit 1",
                (page_id,),
            ).fetchone():
                raise HTTPException(409, "a request to share this page is already waiting; cancel it first")
            act_as(conn, body.actor)
            share = dict(
                conn.execute(
                    """insert into shared_page_share (share_id, page_id, version, content_sha256, targets, reason, requested_by, stages)
                   values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb) returning *""",
                    (
                        new_id("pgs"),
                        page_id,
                        ver["version"],
                        ver["content_sha256"],
                        body.targets,
                        reason,
                        body.actor,
                        json.dumps([{**APPROVE_STAGE, "status": "pending"}]),
                    ),
                ).fetchone()
            )
            if not _ask_approvers(conn, share):
                raise HTTPException(
                    409,
                    "Nobody else who can approve pages is allowed to read what this one was made from, so it can't be shared.",
                )
            return _share_out(conn, share)

    @router.get("/v1/page-shares")
    def list_waiting(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            return pending_for(conn, viewer)

    @router.post("/v1/page-shares/{share_id}/decide")
    def decide(share_id: str, body: ShareDecisionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.principal_id)
            late = _lock_share(conn, share_id)
            expired = window_over(late, late["ttl_hours"])
            if expired:
                _expire(conn, late)
        if expired:
            raise HTTPException(409, WINDOW_OVER)
        with db.tx() as conn:
            share = _lock_share(conn, share_id)
            page_id = share["page_id"]
            ok, why = can_decide_page_share(conn, share, body.principal_id)
            if not ok:
                raise HTTPException(
                    409 if share["status"] != "pending" else 403, why or "you can't decide this"
                )
            page, ver = _page(conn, page_id), _version(conn, page_id, share["version"])
            owner = page["owner_id"]
            if body.allow:
                if body.reviewed_sha256 != share["content_sha256"]:
                    raise HTTPException(409, "open the page and check it first")
                require_active_human(conn, owner)
                if not label_set_readable(ver["label_ids"], viewer_permitted(conn, owner)):
                    raise HTTPException(409, "the page's owner may no longer read what it was made from")
                _check_saved(conn, page_id)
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
            done = dict(
                conn.execute(
                    """update shared_page_share set status = %s, stages = %s::jsonb, current_stage = %s, decision_reason = %s,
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
            who = principal_name(conn, body.principal_id)
            settle_page_share(
                conn,
                share_id,
                f"{'Approved' if body.allow else 'Declined'} by {who}",
                notify_users=(body.principal_id,),
            )
            notify(
                conn,
                [owner],
                kind="approval.decided",
                title=f"{'Your page is shared' if body.allow else 'Your page was not shared'}: {ver['title']}",
                safe_title="Your request to share a page was decided",
                link=f"/a/{page_id}",
                label_ids=ver["label_ids"],
                body=f"{who} {'approved' if body.allow else 'declined'} it.{f' {reason}' if reason else ''}",
                dedupe_key=f"page_share_dec:{share_id}",
                source={"page_share_id": share_id},
            )
            if body.allow:
                named = [t.removeprefix("user:") for t in share["targets"] if t.startswith("user:")]
                notify(
                    conn,
                    [p for p in named if _share_opens(conn, page, ver, p)],
                    kind="page.shared",
                    title=f"{principal_name(conn, owner)} shared a page with you",
                    link=f"/a/{page_id}",
                    dedupe_key=f"page_shared:{share_id}",
                    source={"page_id": page_id},
                )
            return _share_out(conn, done)

    @router.post("/v1/page-shares/{share_id}/end")
    def end_share(share_id: str, body: ShareEndIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Withdraw a request that waits, or take back a share: by the page's owner, or whoever approved it."""
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            share = _lock_share(conn, share_id)
            if body.actor not in (share["requested_by"], share["decided_by"]):
                raise HTTPException(404, "request not found")
            if share["status"] not in ("pending", "approved"):
                raise HTTPException(409, f"this share is already {share['status']}")
            act_as(conn, body.actor)
            taken_back = share["status"] == "approved"
            why = f"{'Taken back' if taken_back else 'Withdrawn'} by {principal_name(conn, body.actor)}"
            return _share_out(
                conn, _end_share(conn, share, "revoked" if taken_back else "cancelled", why, by=body.actor)
            )
