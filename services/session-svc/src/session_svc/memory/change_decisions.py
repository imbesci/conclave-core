from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException

from session_svc.approvals.stage_approval import (
    WINDOW_OVER,
    advance_stage_decision,
    resolve_target_principals,
    window_over,
)
from session_svc.memory.applying.applying import apply_memory_change_in_tx
from session_svc.memory.change_stages import can_decide_memory_change_stage
from session_svc.memory.closing_changes import expire_memory_change_in_tx
from session_svc.memory.evidence_copies import _redact_snapshot
from session_svc.notifications.notify import notify
from session_svc.spaces.membership.acting_for import act_as


def notify_memory_change_stage(conn, req_row: dict[str, Any], *, reminder: bool = False) -> list[str]:
    if req_row.get("status") != "pending":
        return []
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if idx >= len(stages):
        return []
    stage = stages[idx]
    raw_targets = resolve_target_principals(
        conn,
        stage,
        division_id=req_row.get("target_division_id"),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
    )
    targets = [p for p in raw_targets if can_decide_memory_change_stage(conn, req_row, p)[0]]
    if not targets:
        return []
    kind = req_row["request_kind"]
    prefix = "Reminder: " if reminder else ""
    if kind == "remove_active":
        title = f"{prefix}Approve agent memory removal"
        safe_title = title
        warn = " (Flagged: run read untrusted external data)" if req_row.get("untrusted_source") else ""
        body = f'An agent proposed removing "{req_row.get("snapshot_title") or "a memory"}"{warn}.'
    elif kind == "upgrade_room_directive":
        title = f"{prefix}Confirm room-wide memory directive"
        safe_title = title
        body = f'Confirm promoting "{req_row.get("snapshot_title") or "room note"}" into a shared room directive.'
    elif kind == "publish_division":
        title = f"{prefix}Approve division memory publication"
        safe_title = title
        body = f'Review and approve publishing "{req_row.get("snapshot_title") or "memory"}" to the division.'
    else:
        title = f"{prefix}Approve room memory publication"
        safe_title = title
        body = f'Review and approve publishing "{req_row.get("snapshot_title") or "memory"}" to the room.'
    notify(
        conn,
        targets,
        kind="memory_change_request",
        title=title,
        safe_title=safe_title,
        body=body,
        severity="action",
        space_id=req_row.get("target_space_id"),
        epoch=req_row.get("snapshot_epoch"),
        label_ids=list(req_row.get("snapshot_label_ids") or []),
        source={"kind": "memory_change_request", "id": req_row["request_id"]},
        dedupe_key=f"mem_req:{req_row['request_id']}:s{req_row.get('current_stage', 0)}:{'rem' if reminder else 'init'}",
        link="/inbox",
    )
    return targets


def decide_memory_change_in_tx(
    conn,
    request_id: str,
    *,
    actor: str,
    allow: bool,
    reason: str = "",
    reviewed_sha256: str | None = None,
) -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    req = dict(row)
    if window_over(req, req.get("ttl_hours")):
        expire_memory_change_in_tx(conn, request_id)
        raise HTTPException(409, WINDOW_OVER)
    ok_decide, err = can_decide_memory_change_stage(conn, req, actor)
    if not ok_decide:
        raise HTTPException(403, err or "not authorized to decide this request")

    if (
        allow
        and req["request_kind"] in ("publish_division", "publish_space", "upgrade_room_directive")
        and (not reviewed_sha256 or reviewed_sha256.strip() != req["snapshot_sha256"])
    ):
        raise HTTPException(
            400,
            "reviewed_sha256 attestation matching snapshot_sha256 is required to approve this memory publication.",
        )

    stages, outcome, next_idx = advance_stage_decision(
        req.get("stages") or [],
        int(req.get("current_stage") or 0),
        principal_id=actor,
        allow=allow,
        reason=(reason or "").strip()[:500] or None,
    )
    act_as(conn, actor)
    if outcome == "declined":
        conn.execute(
            """
            update memory_change_request
            set stages = %s::jsonb,
                status = 'declined',
                decision_reason = %s,
                updated_at = now()
            where request_id = %s
            """,
            (json.dumps(stages), (reason or "").strip()[:500], request_id),
        )
        return _redact_snapshot(conn, request_id)

    if outcome == "next_stage":
        updated = conn.execute(
            """
            update memory_change_request
            set stages = %s::jsonb,
                current_stage = %s,
                updated_at = now()
            where request_id = %s
            returning *
            """,
            (json.dumps(stages), next_idx, request_id),
        ).fetchone()
        res = dict(updated)
        notify_memory_change_stage(conn, res, reminder=False)
        return res

    conn.execute(
        """
        update memory_change_request
        set stages = %s::jsonb,
            current_stage = %s,
            status = 'approved',
            decision_reason = %s,
            updated_at = now()
        where request_id = %s
        """,
        (json.dumps(stages), next_idx, (reason or "").strip()[:500], request_id),
    )
    return apply_memory_change_in_tx(conn, request_id, actor=actor)
