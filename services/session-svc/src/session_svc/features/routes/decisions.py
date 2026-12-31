from __future__ import annotations

import json
from datetime import UTC, datetime

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.approvals.stage_approval import WINDOW_OVER, advance_stage_decision, window_over
from session_svc.config.roles import _require_active
from session_svc.features.changes import apply_feature_change_in_tx, revert_feature_change_in_tx
from session_svc.features.request_rules import _enrich_request, _expire
from session_svc.features.requests import notify_feature_stage_in_tx
from session_svc.features.schemas import FeatureCancelIn, FeatureDecisionIn, FeatureNotifyIn
from session_svc.features.validation import can_decide_feature_stage, is_feature_owner
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_feature_request
from session_svc.notifications.notify import notify


def _reject_request(
    request_id: str, body: FeatureDecisionIn, conn, row, flag, clean_reason, stages, decider
) -> dict:
    updated = conn.execute(
        """
                    update feature_change_request
                    set status = 'declined', stages = %s::jsonb, decision_reason = %s, updated_at = now()
                    where request_id = %s
                    returning *
                    """,
        (json.dumps(stages), clean_reason, request_id),
    ).fetchone()
    settle_feature_request(conn, request_id, f"Declined by {decider}", notify_users=(body.principal_id,))
    if row["requested_by"] != body.principal_id:
        notify(
            conn,
            [row["requested_by"]],
            kind="approval.decided",
            severity="info",
            title=f"Feature request declined: {flag['display_name']}",
            body=clean_reason or f"{body.principal_id} declined the request.",
            link="/admin/features",
            dedupe_key=f"feat_dec:{request_id}:declined",
            source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
        )
    return {
        "applied": False,
        "request": _enrich_request(conn, updated, {flag["feature_key"]: flag}, body.principal_id),
    }


def _approve_request(
    request_id: str, body: FeatureDecisionIn, conn, row, flag, clean_reason, stages, decider
) -> dict:
    scheduled_for = row.get("scheduled_for")
    is_future_sched = bool(scheduled_for and scheduled_for > datetime.now(UTC))
    next_status = "scheduled" if is_future_sched else "approved"
    updated = conn.execute(
        """
                update feature_change_request
                set status = %s, stages = %s::jsonb, current_stage = %s,
                    decision_reason = coalesce(%s, decision_reason), updated_at = now()
                where request_id = %s
                returning *
                """,
        (next_status, json.dumps(stages), len(stages), clean_reason, request_id),
    ).fetchone()

    applied = False
    if not is_future_sched:
        try:
            updated = apply_feature_change_in_tx(conn, updated, actor=body.principal_id)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        applied = True
        if row["requested_by"] != body.principal_id:
            notify(
                conn,
                [row["requested_by"]],
                kind="approval.decided",
                severity="info",
                title=f"Feature change applied: {flag['display_name']}",
                body=f"Approved by {body.principal_id} and live now.",
                link="/admin/features",
                dedupe_key=f"feat_dec:{request_id}:applied",
                source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
            )
    settle_feature_request(conn, request_id, f"Approved by {decider}", notify_users=(body.principal_id,))
    return {
        "applied": applied,
        "request": _enrich_request(conn, updated, {flag["feature_key"]: flag}, body.principal_id),
    }


def _decide_feature_request(request_id: str, body: FeatureDecisionIn, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, body.principal_id)
        late = conn.execute(
            """select r.*, f.approval_policy from feature_change_request r join feature_flag f using (feature_key)
                   where r.request_id = %s for update of r""",
            (request_id,),
        ).fetchone()
        expired = bool(late) and window_over(late, (late["approval_policy"] or {}).get("ttl_hours"))
        if expired:
            _expire(conn, late)
    if expired:
        raise HTTPException(409, WINDOW_OVER)
    with db.tx() as conn:
        row = conn.execute(
            "select * from feature_change_request where request_id = %s for update", (request_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown feature request")
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s for update", (row["feature_key"],)
        ).fetchone()
        if not flag:
            raise HTTPException(404, "unknown feature")

        ok, deny_reason = can_decide_feature_stage(conn, row, flag, body.principal_id)
        if not ok:
            raise HTTPException(403, deny_reason or "not authorized to decide this stage")

        clean_reason = body.reason.strip()[:1000] or None
        stages, outcome, next_idx = advance_stage_decision(
            row.get("stages") or [],
            int(row.get("current_stage") or 0),
            principal_id=body.principal_id,
            allow=body.allow,
            reason=clean_reason,
        )

        decider = principal_name(conn, body.principal_id)

        if outcome == "declined":
            return _reject_request(request_id, body, conn, row, flag, clean_reason, stages, decider)

        if outcome == "next_stage":
            updated = conn.execute(
                """
                    update feature_change_request
                    set stages = %s::jsonb, current_stage = %s,
                        decision_reason = coalesce(%s, decision_reason), updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                (json.dumps(stages), next_idx, clean_reason, request_id),
            ).fetchone()
            settle_feature_request(
                conn,
                request_id,
                f"{decider} approved this step",
                up_to_stage=next_idx,
                notify_users=(body.principal_id,),
            )
            notify_feature_stage_in_tx(conn, updated, flag)
            return {
                "applied": False,
                "request": _enrich_request(conn, updated, {flag["feature_key"]: flag}, body.principal_id),
            }

        return _approve_request(request_id, body, conn, row, flag, clean_reason, stages, decider)


def _apply_feature_request(request_id: str, db: Database) -> dict:
    with db.tx() as conn:
        row = conn.execute(
            "select * from feature_change_request where request_id = %s for update", (request_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown feature request")
        if row["status"] == "applied":
            return row
        if row["status"] not in ("approved", "scheduled"):
            raise HTTPException(409, f"cannot apply feature request in status {row['status']!r}")
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s", (row["feature_key"],)
        ).fetchone()
        stages = row.get("stages") or []
        last_decider = (stages[-1].get("decided_by") if stages else None) or row["requested_by"]
        try:
            with conn.transaction():
                updated = apply_feature_change_in_tx(conn, row, actor=last_decider)
        except ValueError as exc:
            updated = conn.execute(
                """update feature_change_request set status = 'cancelled', decision_reason = %s, updated_at = now()
                       where request_id = %s returning *""",
                (str(exc)[:500], request_id),
            ).fetchone()
            name = flag["display_name"] if flag else row["feature_key"]
            notify(
                conn,
                [row["requested_by"]],
                kind="approval.decided",
                severity="info",
                title=f"Feature change could not be applied: {name}",
                body=f"It was approved, but {exc}.",
                link="/admin/features",
                dedupe_key=f"feat_dec:{request_id}:cancelled",
                source={"feature_request_id": request_id, "feature_key": row["feature_key"]},
            )
            return updated
        if flag:
            notify(
                conn,
                [row["requested_by"]],
                kind="approval.decided",
                severity="info",
                title=f"Feature change applied: {flag['display_name']}",
                body=f"Your change to {flag['display_name']} is now live.",
                link="/admin/features",
                dedupe_key=f"feat_dec:{request_id}:applied",
                source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
            )
        return updated


def _revert_feature_request(request_id: str, db: Database) -> dict:
    with db.tx() as conn:
        row = conn.execute(
            "select * from feature_change_request where request_id = %s for update", (request_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown feature request")
        if row.get("reverted_at") is not None or row["status"] != "applied":
            return row
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s", (row["feature_key"],)
        ).fetchone()
        updated = revert_feature_change_in_tx(conn, row)
        if flag:
            notify(
                conn,
                [row["requested_by"]],
                kind="feature.reverted",
                severity="info",
                title=f"Time-boxed feature rule expired: {flag['display_name']}",
                body=f"The temporary rule for {flag['display_name']} has automatically reverted.",
                link="/admin/features",
                dedupe_key=f"feat_rev:{request_id}",
                source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
            )
        return updated


def _notify_feature_request(request_id: str, body: FeatureNotifyIn, db: Database) -> dict:
    with db.tx() as conn:
        row = conn.execute(
            "select * from feature_change_request where request_id = %s", (request_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown feature request")
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s", (row["feature_key"],)
        ).fetchone()
        if not flag:
            return {"notified": []}
        told = notify_feature_stage_in_tx(conn, row, flag, reminder=body.reminder)
        return {"notified": told}


def _expire_feature_request(request_id: str, db: Database) -> dict:
    with db.tx() as conn:
        row = conn.execute(
            "select * from feature_change_request where request_id = %s for update", (request_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown feature request")
        if row["status"] != "pending":
            return row
        return _expire(conn, row)


def _cancel_feature_request(request_id: str, body: FeatureCancelIn, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, body.actor)
        row = conn.execute(
            "select * from feature_change_request where request_id = %s for update", (request_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown feature request")
        if row["status"] not in ("pending", "scheduled"):
            raise HTTPException(409, f"cannot cancel request in status {row['status']!r}")
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s", (row["feature_key"],)
        ).fetchone()
        allowed = (
            row["requested_by"] == body.actor
            or can(conn, body.actor, "features.govern")
            or (flag is not None and is_feature_owner(conn, body.actor, flag))
        )
        if not allowed:
            raise HTTPException(
                403, "only the requester, feature owner, or feature governance admin can cancel this"
            )
        updated = conn.execute(
            """
                update feature_change_request
                set status = 'cancelled', decision_reason = %s, updated_at = now()
                where request_id = %s
                returning *
                """,
            (body.reason.strip() or f"Cancelled by {body.actor}", request_id),
        ).fetchone()
        settle_feature_request(conn, request_id, "No longer needed", notify_users=(body.actor,))
        return updated


def add_decisions_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/feature-requests/{request_id}/decide")
    def decide_feature_request(request_id: str, body: FeatureDecisionIn, _=EdgeOrCoreCaller) -> dict:
        return _decide_feature_request(request_id, body, db)

    @router.post("/v1/feature-requests/{request_id}/apply")
    def apply_feature_request(request_id: str, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity once approved (idempotent if already applied in /decide)."""
        return _apply_feature_request(request_id, db)

    @router.post("/v1/feature-requests/{request_id}/revert")
    def revert_feature_request(request_id: str, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity (or sweeper) when a time-boxed rollout's ``expires_at`` elapses."""
        return _revert_feature_request(request_id, db)

    @router.post("/v1/feature-requests/{request_id}/notify")
    def notify_feature_request(request_id: str, body: FeatureNotifyIn, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity for stage notifications & SLA reminders."""
        return _notify_feature_request(request_id, body, db)

    @router.post("/v1/feature-requests/{request_id}/expire")
    def expire_feature_request(request_id: str, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity when an unapproved request passes its TTL."""
        return _expire_feature_request(request_id, db)

    @router.post("/v1/feature-requests/{request_id}/cancel")
    def cancel_feature_request(request_id: str, body: FeatureCancelIn, _=EdgeOrCoreCaller) -> dict:
        return _cancel_feature_request(request_id, body, db)
