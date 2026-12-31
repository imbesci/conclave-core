from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.calculators.library import promotion_apply, promotion_stages
from session_svc.calculators.library.schemas import AgentsOrCoreCaller, PromotionNotifyIn
from session_svc.calculators.library.serializing.promotions import _expire
from session_svc.notifications.notify import notify


def add_promotion_internal_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/internal/calculator-promotions/{request_id}")
    def internal_get_promotion(request_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            out = dict(row)
            out.pop("document_snapshot", None)
            out.pop("test_cases_snapshot", None)
            return out

    @router.post("/v1/internal/calculator-promotions/{request_id}/notify")
    def internal_notify_stage(
        request_id: str, body: PromotionNotifyIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            notified = promotion_stages.notify_promotion_stage_in_tx(conn, dict(row), reminder=body.reminder)
            return {"notified": notified}

    @router.post("/v1/internal/calculator-promotions/{request_id}/apply")
    def internal_apply_promotion(request_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            stages = row.get("stages") or []
            actor = (stages[-1].get("decided_by") if stages else None) or row["requested_by"]
            try:
                with conn.transaction():
                    applied = promotion_apply.apply_calculator_promotion_in_tx(conn, dict(row), actor=actor)
            except ValueError as exc:
                if row["status"] != "approved":
                    raise HTTPException(409, str(exc)) from exc
                applied = conn.execute(
                    """update calculator_promotion_request
                       set status = 'cancelled', document_snapshot = null, test_cases_snapshot = null,
                           decision_reason = %s, updated_at = now()
                       where request_id = %s returning *""",
                    (str(exc)[:500], request_id),
                ).fetchone()
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Calculator could not be published: {row['title']}",
                    body=f"It was approved, but {exc}.",
                    link="/scenarios",
                    dedupe_key=f"calc_promo_dec:{request_id}:cancelled",
                    source={"calculator_promotion_id": request_id},
                )
            out = dict(applied)
            out.pop("document_snapshot", None)
            out.pop("test_cases_snapshot", None)
            return out

    @router.post("/v1/internal/calculator-promotions/{request_id}/expire")
    def internal_expire_promotion(request_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from calculator_promotion_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "promotion request not found")
            if row["status"] != "pending":
                out = dict(row)
                out.pop("document_snapshot", None)
                out.pop("test_cases_snapshot", None)
                return out
            updated = _expire(conn, row)
            out = dict(updated)
            out.pop("document_snapshot", None)
            out.pop("test_cases_snapshot", None)
            return out
