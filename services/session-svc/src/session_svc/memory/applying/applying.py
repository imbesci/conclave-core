from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.memory.applying.drift import Drifted
from session_svc.memory.applying.existing_memory import remove_memory, upgrade_to_directive
from session_svc.memory.applying.publishing import publish_to_division, publish_to_room
from session_svc.memory.evidence_copies import _redact_snapshot
from session_svc.spaces.membership.acting_for import act_as

_APPLY_BY_KIND = {
    "remove_active": remove_memory,
    "upgrade_room_directive": upgrade_to_directive,
    "publish_space": publish_to_room,
    "publish_division": publish_to_division,
}


def apply_memory_change_in_tx(conn, request_id: str, *, actor: str = "system") -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    request = dict(row)
    if request["status"] == "applied":
        return request
    if request["status"] != "approved":
        raise HTTPException(409, f"cannot apply request in status {request['status']}")

    act_as(conn, actor)
    conn.execute("select set_config('conclave.system_memory_op', '1', true)")
    try:
        memory_id = _APPLY_BY_KIND[request["request_kind"]](conn, request, actor)
    except Drifted as drifted:
        return _cancel(conn, request_id, str(drifted))
    return _mark_applied(conn, request, memory_id)


def _cancel(conn, request_id: str, reason: str) -> dict[str, Any]:
    conn.execute(
        "update memory_change_request set status = 'cancelled', decision_reason = %s, updated_at = now() where request_id = %s",
        (reason, request_id),
    )
    return _redact_snapshot(conn, request_id)


def _mark_applied(conn, request: dict[str, Any], memory_id: str) -> dict[str, Any]:
    updated = conn.execute(
        """
        update memory_change_request
        set status = 'applied',
            applied_memory_id = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (memory_id, request["request_id"]),
    ).fetchone()
    if request.get("source_scope") in ("personal", "session") or request["request_kind"] == "remove_active":
        return _redact_snapshot(conn, request["request_id"])
    return dict(updated)
