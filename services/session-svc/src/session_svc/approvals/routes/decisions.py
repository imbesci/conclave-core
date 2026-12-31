from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.approvals.deciding import _decide_approval_in_tx
from session_svc.approvals.policy_matching import expire_pending_approvals
from session_svc.approvals.schemas import DecisionIn
from session_svc.approvals.stages import can_decide_approval_stage
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.task_context import _task
from session_svc.teams.bridge.publishing import publish_approval_to_bridges


def add_decisions_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/approvals")
    def list_approvals(principal_id: str, status: str = "pending", _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            from session_svc.access.viewer_access.approvals import (
                pending_approval_candidates,
                viewer_may_read_approval,
            )
            from session_svc.access.viewer_access.rooms import require_active_principal

            require_active_principal(conn, principal_id)
            expire_wall_crossings(conn, principal_id=principal_id)
            expire_pending_approvals(conn)
            if status != "pending":
                rows = conn.execute(
                    """
                    select a.*, t.space_id, t.status as task_status, case when sm.principal_id is not null then s.name end as space_name
                    from approval a
                    join task t using (task_id)
                    join space s using (space_id)
                    left join space_member sm on sm.space_id = t.space_id and sm.principal_id = %(me)s
                    where a.status = %(status)s
                      and (
                        a.approver = %(me)s
                        or exists (
                          select 1 from jsonb_array_elements(
                            case when jsonb_typeof(a.stages) = 'array' then a.stages else '[]'::jsonb end
                          ) st
                          where st->>'decided_by' = %(me)s
                        )
                      )
                    order by a.created_at
                    """,
                    {"me": principal_id, "status": status},
                ).fetchall()
                return [r for r in rows if viewer_may_read_approval(conn, r, principal_id)]

            rows = pending_approval_candidates(conn, principal_id)
            eligible: list[dict] = []
            for r in rows:
                ok, _ = can_decide_approval_stage(conn, r, principal_id)
                if ok and viewer_may_read_approval(conn, r, principal_id):
                    eligible.append(r)
            return eligible

    @router.post("/v1/approvals/{approval_id}/decide")
    def decide(approval_id: str, body: DecisionIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            prev = conn.execute(
                "select status, current_stage from approval where approval_id = %s", (approval_id,)
            ).fetchone()
            updated = _decide_approval_in_tx(
                conn, approval_id, body.principal_id, body.allow, reason=body.reason
            )
            if (
                not prev
                or prev["status"] != updated["status"]
                or prev["current_stage"] != updated.get("current_stage")
            ):
                task = _task(conn, updated["task_id"])
                space = _space(conn, task["space_id"], for_update=False)
                publish_approval_to_bridges(
                    conn, space=space, epoch=task["epoch"], approval=updated, is_update=True
                )
        return updated
