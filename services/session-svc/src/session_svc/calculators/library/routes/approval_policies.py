from __future__ import annotations

import json
from typing import Any, Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import permission_scopes, require_permission
from session_svc.calculators.library import feature_checks, promotion_stages
from session_svc.calculators.library.access import require_active_human
from session_svc.calculators.library.schemas import ApprovalPolicyPutIn


def add_approval_policies_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/calculators/approval-policies")
    def list_approval_policies(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_human(conn, viewer)
            feature_checks.require_calculators_enabled(conn, viewer)
            scopes = (
                permission_scopes(conn, viewer, "calculators.manage")
                | permission_scopes(conn, viewer, "calculators.approve")
                | permission_scopes(conn, viewer, "policies.platform")
            )
            if not scopes:
                raise HTTPException(403, "not authorized to view calculator approval policies")
            rows = conn.execute(
                "select * from calculator_approval_policy order by target_scope, division_id nulls first"
            ).fetchall()
            if "*" in scopes:
                return [dict(r) for r in rows]
            return [dict(r) for r in rows if r["division_id"] is None or r["division_id"] in scopes]

    @router.put("/v1/calculators/approval-policies/{target_scope}")
    def update_approval_policy(
        target_scope: Literal["space", "group", "division", "global"],
        body: ApprovalPolicyPutIn,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            feature_checks.require_calculators_enabled(conn, body.actor)
            if body.division_id and target_scope != "division":
                raise HTTPException(400, "division_id override is only valid for target_scope='division'")
            if (
                body.division_id
                and not conn.execute(
                    "select 1 from division where division_id = %s", (body.division_id,)
                ).fetchone()
            ):
                raise HTTPException(404, "unknown division_id")
            require_permission(
                conn,
                body.actor,
                "calculators.manage",
                "policies.platform",
                division_id=body.division_id,
            )
            try:
                stages = promotion_stages.validate_promotion_stages(
                    conn, [s.model_dump() for s in body.stages]
                )
            except (ValueError, TypeError) as exc:
                raise HTTPException(400, str(exc)) from exc

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            existing = conn.execute(
                """
                select policy_id from calculator_approval_policy
                where target_scope = %s and division_id is not distinct from %s
                """,
                (target_scope, body.division_id),
            ).fetchone()
            if existing:
                row = conn.execute(
                    """
                    update calculator_approval_policy
                    set stages = %s::jsonb, allow_self_approve = %s, reminder_hours = %s, ttl_hours = %s,
                        updated_by = %s, updated_at = now()
                    where policy_id = %s
                    returning *
                    """,
                    (
                        json.dumps(stages),
                        body.allow_self_approve,
                        body.reminder_hours,
                        body.ttl_hours,
                        body.actor,
                        existing["policy_id"],
                    ),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    insert into calculator_approval_policy
                      (policy_id, target_scope, division_id, stages, allow_self_approve, reminder_hours, ttl_hours, updated_by)
                    values (%s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                    returning *
                    """,
                    (
                        new_id("cap"),
                        target_scope,
                        body.division_id,
                        json.dumps(stages),
                        body.allow_self_approve,
                        body.reminder_hours,
                        body.ttl_hours,
                        body.actor,
                    ),
                ).fetchone()
            return dict(row)
