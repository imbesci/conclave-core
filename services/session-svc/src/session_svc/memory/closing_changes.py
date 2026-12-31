from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.memory.evidence_copies import _redact_snapshot
from session_svc.spaces.membership.acting_for import act_as
from session_svc.tasks.supervised import supervise


def expire_memory_change_in_tx(conn, request_id: str) -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    if row["status"] != "pending":
        return dict(row)
    conn.execute(
        """
        update memory_change_request
        set status = 'expired',
            decision_reason = 'expired before decision',
            updated_at = now()
        where request_id = %s
        """,
        (request_id,),
    )
    return _redact_snapshot(conn, request_id)


def cancel_memory_change_in_tx(conn, request_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    if row["status"] != "pending":
        raise HTTPException(409, f"cannot cancel request in status {row['status']}")
    can_admin_cancel = (
        row.get("target_scope") == "division"
        and bool(row.get("target_division_id"))
        and can(conn, actor, "memory.manage", row.get("target_division_id"))
    )
    if row["requested_by"] != actor and not can_admin_cancel:
        raise HTTPException(403, "only the requester or a division memory manager can cancel this request")
    act_as(conn, actor)
    conn.execute(
        """
        update memory_change_request
        set status = 'cancelled',
            decision_reason = %s,
            updated_at = now()
        where request_id = %s
        """,
        ((reason or "cancelled by requester").strip()[:500], request_id),
    )
    return _redact_snapshot(conn, request_id)


def _open_memory_changes(conn) -> list[dict]:
    return conn.execute(
        """select request_id as id, status || ':' || current_stage as rev
           from memory_change_request
           where status in ('pending', 'approved')
           order by created_at"""
    ).fetchall()


supervise("memory_change", open=_open_memory_changes)
