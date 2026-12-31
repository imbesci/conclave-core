from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.approvals.stage_approval import WINDOW_OVER, advance_stage_decision, window_over
from session_svc.calculators.library import feature_checks, promotion_apply, promotion_stages, text_cleaning
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import PromotionCancelIn, PromotionDecisionIn
from session_svc.calculators.library.serializing.promotions import (
    _PROMO_META_COLUMNS,
    _enrich_promotion,
    _expire,
    _promotion_viewer_access,
)
from session_svc.calculators.library.serializing.scope_labels import _batch_scope_label_maps
from session_svc.features.evaluation import is_feature_enabled
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_calculator_promotion
from session_svc.notifications.notify import notify


def add_promotions_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/calculator-promotions/pending-count")
    def pending_promotion_count(viewer: str, _=EdgeOrCoreCaller) -> dict[str, int]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            if not is_feature_enabled(conn, "calculators", viewer):
                return {"count": 0}
            rows = conn.execute(
                """
                select request_id, target_scope, target_space_id, target_group_id, target_division_id,
                       requested_by, stages, current_stage, allow_self_approve, status
                from calculator_promotion_request
                where status = 'pending'
                order by created_at desc
                limit 100
                """
            ).fetchall()
            count = sum(
                1 for r in rows if promotion_stages.can_decide_promotion_stage(conn, dict(r), viewer)[0]
            )
            return {"count": count}

    @router.get("/v1/calculator-promotions")
    def list_promotions(
        viewer: str,
        status: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            feature_checks.require_calculators_enabled(conn, viewer)
            params: list[Any] = []
            where = ""
            if status and status != "all":
                where = "where r.status = %s"
                params.append(status)
            rows = conn.execute(
                f"""
                select {_PROMO_META_COLUMNS}, p.display_name as requested_by_name
                from calculator_promotion_request r
                left join principal p on p.principal_id = r.requested_by
                {where}
                order by case when r.status = 'pending' then 0 else 1 end, r.created_at desc
                limit 100
                """,
                params,
            ).fetchall()
            visible_rows: list[dict[str, Any]] = []
            for r in rows:
                rd = dict(r)
                can_view, _can_snap, _can_dec, _why = _promotion_viewer_access(conn, rd, viewer)
                if can_view:
                    visible_rows.append(rd)
            label_maps = _batch_scope_label_maps(conn, visible_rows)
            return [
                _enrich_promotion(conn, rd, viewer=viewer, include_preview=False, label_maps=label_maps)
                for rd in visible_rows
            ]

    @router.get("/v1/calculator-promotions/{request_id}")
    def get_promotion(request_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            feature_checks.require_calculators_enabled(conn, viewer)
            row = conn.execute(
                """
                select r.*, p.display_name as requested_by_name
                from calculator_promotion_request r
                left join principal p on p.principal_id = r.requested_by
                where r.request_id = %s
                """,
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            rd = dict(row)
            can_view, can_snap, _can_dec, _why = _promotion_viewer_access(conn, rd, viewer)
            if not can_view:
                raise HTTPException(404, "promotion request not found")
            return _enrich_promotion(conn, rd, viewer=viewer, include_preview=can_snap)

    @router.post("/v1/calculator-promotions/{request_id}/decide")
    def decide_promotion(request_id: str, body: PromotionDecisionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.principal_id)
            feature_checks.require_calculators_enabled(conn, body.principal_id)
            late = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update", (request_id,)
            ).fetchone()
            expired = bool(late) and window_over(late, late["ttl_hours"])
            if expired:
                _expire(conn, late)
        if expired:
            raise HTTPException(409, WINDOW_OVER)
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update",
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            ok, why = promotion_stages.can_decide_promotion_stage(conn, dict(row), body.principal_id)
            if not ok:
                raise HTTPException(403, why or "not authorized to decide this stage")

            if (
                body.allow
                and body.reviewed_sha256 is not None
                and body.reviewed_sha256.strip() != row["document_sha256"]
            ):
                raise HTTPException(
                    409,
                    "reviewed_sha256 does not match the promotion snapshot; reload and review the current snapshot before approving.",
                )

            clean_reason = text_cleaning.clean_single_line(body.reason, 1000) or None
            if clean_reason:
                from session_svc.governance.content_guard.checking import (
                    check_text_dlp_global,
                    classify_and_check_room_content,
                )

                if row.get("target_scope") == "space" and row.get("target_space_id"):
                    sp_row = conn.execute(
                        "select * from space where space_id = %s", (row["target_space_id"],)
                    ).fetchone()
                    if sp_row:
                        classify_and_check_room_content(
                            conn,
                            space=sp_row,
                            actor=body.principal_id,
                            texts=[clean_reason],
                            existing_label_ids=[],
                            epoch=int(sp_row["current_epoch"]),
                            enforce_actor=True,
                            enforce_epoch=True,
                        )
                else:
                    check_text_dlp_global(conn, texts=[clean_reason], actor=body.principal_id)
            stages, outcome, next_idx = advance_stage_decision(
                row["stages"] or [],
                int(row["current_stage"] or 0),
                principal_id=body.principal_id,
                allow=body.allow,
                reason=clean_reason,
            )

            conn.execute("select set_config('conclave.actor', %s, true)", (body.principal_id,))
            decider = principal_name(conn, body.principal_id)

            if outcome == "declined":
                updated = conn.execute(
                    """
                    update calculator_promotion_request
                    set status = 'declined',
                        document_snapshot = null,
                        test_cases_snapshot = null,
                        stages = %s::jsonb,
                        decision_reason = %s,
                        updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                    (json.dumps(stages), clean_reason, request_id),
                ).fetchone()
                settle_calculator_promotion(
                    conn, request_id, f"Declined by {decider}", notify_users=(body.principal_id,)
                )
                if row["requested_by"] != body.principal_id:
                    notify(
                        conn,
                        [row["requested_by"]],
                        kind="approval.decided",
                        severity="info",
                        title=f"Calculator promotion declined: {row['title']}",
                        body=clean_reason or f"{body.principal_id} declined the request.",
                        link="/scenarios",
                        dedupe_key=f"calc_promo_dec:{request_id}:declined",
                        source={"calculator_promotion_id": request_id},
                    )
                return {
                    "applied": False,
                    "request": _enrich_promotion(
                        conn, dict(updated), viewer=body.principal_id, include_preview=False
                    ),
                }

            if outcome == "next_stage":
                updated = conn.execute(
                    """
                    update calculator_promotion_request
                    set stages = %s::jsonb, current_stage = %s,
                        decision_reason = coalesce(%s, decision_reason), updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                    (json.dumps(stages), next_idx, clean_reason, request_id),
                ).fetchone()
                settle_calculator_promotion(
                    conn,
                    request_id,
                    f"{decider} approved this step",
                    up_to_stage=next_idx,
                    notify_users=(body.principal_id,),
                )
                promotion_stages.notify_promotion_stage_in_tx(conn, dict(updated), reminder=False)
                return {
                    "applied": False,
                    "request": _enrich_promotion(
                        conn, dict(updated), viewer=body.principal_id, include_preview=False
                    ),
                }

            updated = conn.execute(
                """
                update calculator_promotion_request
                set status = 'approved', stages = %s::jsonb, current_stage = %s,
                    decision_reason = coalesce(%s, decision_reason), updated_at = now()
                where request_id = %s
                returning *
                """,
                (json.dumps(stages), len(stages), clean_reason, request_id),
            ).fetchone()
            try:
                applied = promotion_apply.apply_calculator_promotion_in_tx(
                    conn, dict(updated), actor=body.principal_id
                )
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from exc
            settle_calculator_promotion(
                conn, request_id, f"Approved by {decider}", notify_users=(body.principal_id,)
            )
            if row["requested_by"] != body.principal_id:
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Calculator published: {row['title']}",
                    body=f"Approved by {body.principal_id} and live at {applied['target_scope']} scope (v{applied['applied_version']}).",
                    link="/scenarios",
                    dedupe_key=f"calc_promo_dec:{request_id}:applied",
                    source={
                        "calculator_promotion_id": request_id,
                        "applied_calc_id": applied["applied_calc_id"],
                    },
                )
            return {
                "applied": True,
                "request": _enrich_promotion(conn, applied, viewer=body.principal_id, include_preview=False),
            }

    @router.post("/v1/calculator-promotions/{request_id}/cancel")
    def cancel_promotion(request_id: str, body: PromotionCancelIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            feature_checks.require_calculators_enabled(conn, body.actor)
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update",
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            if row["requested_by"] != body.actor and not can(conn, body.actor, "calculators.manage"):
                raise HTTPException(403, "only the requester or a calculator manager can cancel this request")
            if row["status"] != "pending":
                raise HTTPException(409, f"cannot cancel promotion in status {row['status']!r}")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            updated = conn.execute(
                """
                update calculator_promotion_request
                set status = 'cancelled',
                    document_snapshot = null,
                    test_cases_snapshot = null,
                    decision_reason = %s,
                    updated_at = now()
                where request_id = %s
                returning *
                """,
                (text_cleaning.clean_single_line(body.reason, 500) or "Withdrawn by requester", request_id),
            ).fetchone()
            settle_calculator_promotion(conn, request_id, "No longer needed", notify_users=(body.actor,))
            return {
                "request": _enrich_promotion(conn, dict(updated), viewer=body.actor, include_preview=False)
            }
