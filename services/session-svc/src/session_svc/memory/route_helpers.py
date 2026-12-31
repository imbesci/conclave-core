from __future__ import annotations

import json
from typing import Any

from conclave_labels import Label
from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    barriers_of,
    intern_label,
    space_member_barriers,
)
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.features.evaluation import is_feature_enabled
from session_svc.memory.memory_rules import REPETITION_GRADUATION_SESSIONS
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.memory.versions import count_distinct_evidence_sessions


def _can_edit_memory(conn, mem: dict[str, Any], actor: str) -> bool:
    scope = mem["scope"]
    if scope in ("personal", "session"):
        return mem.get("owner_id") == actor
    if scope == "space":
        sp = conn.execute(
            "select kind, division_id, closed_by from space where space_id = %s", (mem["space_id"],)
        ).fetchone()
        if not sp or sp.get("closed_by"):
            return False
        if mem["created_by"] == actor:
            return True
        return sp["kind"] == "division" and can(conn, actor, "content.moderate", sp.get("division_id"))
    if scope == "division":
        return can(conn, actor, "memory.manage", mem.get("division_id"))
    return False


def _enrich_memory_row(
    conn,
    row: dict[str, Any],
    viewer: str,
    *,
    distinct_sessions_map: dict[str, int] | None = None,
    evidence_count_map: dict[str, int] | None = None,
    pending_req_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    mid = row["memory_id"]
    dist_sess = (
        distinct_sessions_map.get(mid, 0)
        if distinct_sessions_map is not None
        else count_distinct_evidence_sessions(conn, mid)
    )
    ev_cnt = evidence_count_map.get(mid, 0) if evidence_count_map is not None else 0
    out = {k: v for k, v in row.items() if k != "tsv"}
    out["distinct_sessions"] = dist_sess
    out["graduation_ready"] = bool(
        out.get("status") == "candidate" and dist_sess >= REPETITION_GRADUATION_SESSIONS
    )
    out["evidence_count"] = ev_cnt
    out["hit_count"] = int(out.get("hit_count") or 0)
    out["pending_request_id"] = pending_req_map.get(mid) if pending_req_map is not None else None
    out["can_edit"] = _can_edit_memory(conn, out, viewer)
    out["can_delete"] = out["can_edit"]
    return out


def _lock_root_task(conn, root_task_id: str) -> None:
    """Serialize concurrent memory writes for the same root task (M10)."""
    conn.execute("select task_id from task where task_id = %s for update", (root_task_id,))


def _claim_tool_call(
    conn, task_id: str, root_task_id: str, call_id: str, tool: str
) -> tuple[bool, dict[str, Any] | None]:
    """Atomically claim a tool call idempotency slot BEFORE running mutations (M10).

    Returns ``(True, None)`` if claimed by this transaction, or ``(False, cached_response)`` if already run.
    """
    _lock_root_task(conn, root_task_id)
    inserted = conn.execute(
        """
        insert into memory_tool_call (task_id, call_id, tool, response)
        values (%s, %s, %s, '{}'::jsonb)
        on conflict (task_id, call_id) do nothing
        returning task_id
        """,
        (task_id, call_id, tool),
    ).fetchone()
    if inserted is None:
        row = conn.execute(
            "select response from memory_tool_call where task_id = %s and call_id = %s",
            (task_id, call_id),
        ).fetchone()
        return False, (dict(row["response"]) if row and isinstance(row.get("response"), dict) else {})
    return True, None


def _finish_tool_call(conn, task_id: str, call_id: str, response: dict[str, Any]) -> None:
    conn.execute(
        "update memory_tool_call set response = %s::jsonb where task_id = %s and call_id = %s",
        (json.dumps(response, default=str), task_id, call_id),
    )


def _division_barrier_ok(conn, viewer: str, division_id: str, person: dict[str, Any]) -> bool:
    """Check whether ``viewer`` has no ethical-wall conflict with ``division_id``'s division spaces (M13)."""
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id = %s",
        (division_id,),
    ).fetchall()
    if not div_spaces:
        return True
    conflicts = barrier_conflicts(conn)
    person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
    return any(
        authorize_join(
            person_b,
            dict(sp),
            space_member_barriers(conn, sp["space_id"]),
            True,
            has_wall_crossing=False,
            conflict_pairs=conflicts,
        ).allowed
        for sp in div_spaces
    )


def _has_restricted_labels(conn, label_ids: set[int]) -> bool:
    if not label_ids:
        return False
    unlabelled_id = int(intern_label(conn, Label.of([], [])))
    return any(lid != unlabelled_id for lid in label_ids)


def _check_memory_task_policy(conn, task: dict, space: dict, tool: str) -> None:
    is_chat = (task.get("purpose") or "chat") == "chat"
    blocked = check_tool_policy_allowed(conn, task, space, tool, check_scope=not is_chat)
    if blocked is not None:
        raise HTTPException(403, blocked)
    from session_svc.approvals.tool_approvals.verification import require_promoted_tool_approval

    require_promoted_tool_approval(conn, task, tool)


def _maybe_redact_inaccessible_requester_view(
    conn, rd: dict[str, Any], viewer: str, can_dec: bool
) -> dict[str, Any]:
    """Low-4: If a non-approver requester lost read access to the source memory, blank frozen snapshot fields."""
    if can_dec or rd.get("requested_by") != viewer:
        return rd
    src_mid = rd.get("source_memory_id")
    if not src_mid:
        return rd
    src_mem = conn.execute("select * from memory where memory_id = %s", (src_mid,)).fetchone()
    if src_mem is None or not can_viewer_read_memory(conn, dict(src_mem), viewer):
        return {
            **rd,
            "snapshot_title": "",
            "snapshot_body": "",
            "snapshot_keywords": [],
            "snapshot_subject_key": "",
            "rationale": "",
        }
    return rd


def _require_memory_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    if not is_feature_enabled(conn, "memory", principal_id, space_id=space_id):
        raise HTTPException(403, "Memory is disabled by feature flag policy.")
