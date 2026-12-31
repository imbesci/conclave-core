from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.calculators.library.promotion_requests.submitting import submit_promotion
from session_svc.calculators.library.schemas import PromotionCreateIn


def add_promotion_requests_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/calculators/{calc_id}/promotions", status_code=201)
    def create_promotion_request(calc_id: str, body: PromotionCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Submit a frozen calculator snapshot for Temporal multi-stage approval to a broader scope."""
        with db.tx() as conn:
            return submit_promotion(conn, calc_id, body)
