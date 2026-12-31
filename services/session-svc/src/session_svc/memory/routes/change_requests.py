from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.approvals.stage_approval import CancelRequestIn
from session_svc.memory.change_decisions import decide_memory_change_in_tx
from session_svc.memory.change_requests.publishing import create_publish_or_upgrade_request
from session_svc.memory.change_stages import can_decide_memory_change_stage
from session_svc.memory.closing_changes import cancel_memory_change_in_tx
from session_svc.memory.route_helpers import (
    _maybe_redact_inaccessible_requester_view,
    _require_memory_enabled,
)
from session_svc.memory.schemas import DecideMemoryChangeIn, PublishMemoryIn


def _publish_or_upgrade_memory(memory_id: str, body: PublishMemoryIn, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        require_active_principal(conn, body.actor)
        _require_memory_enabled(conn, body.actor, space_id=body.target_space_id)
        return create_publish_or_upgrade_request(
            conn,
            actor=body.actor,
            memory_id=memory_id,
            request_kind=body.request_kind,
            target_space_id=body.target_space_id,
            target_division_id=body.target_division_id,
            target_authority=body.target_authority,
            rationale=body.rationale,
        )


def _list_memory_change_requests(viewer: str, status: str | None, db: Database) -> list[dict[str, Any]]:
    with db.tx() as conn:
        require_active_principal(conn, viewer)
        _require_memory_enabled(conn, viewer)
        managed_scopes = permission_scopes(conn, viewer, "memory.manage")
        has_global_manage = "*" in managed_scopes
        params: list[Any] = [viewer, viewer, has_global_manage, sorted(managed_scopes)]
        status_clause = ""
        if status:
            status_clause = "and r.status = %s"
            params.append(status)
        rows = conn.execute(
            f"""
                select r.*, coalesce(p.display_name, r.requested_by) as requested_by_name,
                       d.display_name as target_division_name, s.name as target_space_name
                from memory_change_request r
                left join principal p on p.principal_id = r.requested_by
                left join division d on d.division_id = r.target_division_id
                left join space s on s.space_id = r.target_space_id
                where (
                  r.requested_by = %s
                  or (r.target_space_id is not null and exists (
                        select 1 from space_member sm
                        where sm.space_id = r.target_space_id and sm.principal_id = %s
                     ))
                  or (r.target_division_id is not null and (%s or r.target_division_id = any(%s)))
                )
                {status_clause}
                order by r.created_at desc
                limit 100
                """,
            tuple(params),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            rd = dict(r)
            can_dec, _ = can_decide_memory_change_stage(conn, rd, viewer)
            if rd["requested_by"] == viewer or can_dec:
                rd = _maybe_redact_inaccessible_requester_view(conn, rd, viewer, can_dec)
                rd["can_decide"] = can_dec
                out.append(rd)
        return out


def _get_memory_change_request(request_id: str, viewer: str, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        require_active_principal(conn, viewer)
        _require_memory_enabled(conn, viewer)
        row = conn.execute(
            """
                select r.*, coalesce(p.display_name, r.requested_by) as requested_by_name,
                       d.display_name as target_division_name, s.name as target_space_name
                from memory_change_request r
                left join principal p on p.principal_id = r.requested_by
                left join division d on d.division_id = r.target_division_id
                left join space s on s.space_id = r.target_space_id
                where r.request_id = %s
                """,
            (request_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown memory change request")
        rd = dict(row)
        can_dec, _ = can_decide_memory_change_stage(conn, rd, viewer)
        if rd["requested_by"] != viewer and not can_dec:
            raise HTTPException(404, "unknown memory change request")
        rd = _maybe_redact_inaccessible_requester_view(conn, rd, viewer, can_dec)
        rd["can_decide"] = can_dec
        return rd


def _decide_memory_change(request_id: str, body: DecideMemoryChangeIn, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        _require_memory_enabled(conn, body.actor)
        return decide_memory_change_in_tx(
            conn,
            request_id,
            actor=body.actor,
            allow=body.allow,
            reason=body.reason,
            reviewed_sha256=body.reviewed_sha256,
        )


def add_change_requests_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/memories/{memory_id}/publish", status_code=201)
    def publish_or_upgrade_memory(
        memory_id: str, body: PublishMemoryIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        return _publish_or_upgrade_memory(memory_id, body, db)

    @router.get("/v1/memory-change-requests")
    def list_memory_change_requests(
        viewer: str,
        status: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> list[dict[str, Any]]:
        return _list_memory_change_requests(viewer, status, db)

    @router.get("/v1/memory-change-requests/{request_id}")
    def get_memory_change_request(request_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        return _get_memory_change_request(request_id, viewer, db)

    @router.post("/v1/memory-change-requests/{request_id}/decide")
    def decide_memory_change(
        request_id: str, body: DecideMemoryChangeIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        return _decide_memory_change(request_id, body, db)

    @router.post("/v1/memory-change-requests/{request_id}/cancel")
    def cancel_memory_change(request_id: str, body: CancelRequestIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            return cancel_memory_change_in_tx(conn, request_id, actor=body.actor, reason=body.reason)
