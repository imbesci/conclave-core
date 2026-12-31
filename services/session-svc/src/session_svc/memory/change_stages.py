from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.access.permissions import can
from session_svc.approvals.stage_approval import can_decide_staged_request
from session_svc.memory.reading_rights import can_viewer_read_memory


def can_decide_memory_change_stage(
    conn, req_row: dict[str, Any], principal_id: str
) -> tuple[bool, str | None]:
    ok, err = can_decide_staged_request(
        conn,
        req_row,
        principal_id,
        allow_self_approve=bool(req_row.get("allow_self_approve", False)),
        division_id=req_row.get("target_division_id"),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
        self_deny_msg="separation of duties: requester cannot approve their own memory change request",
    )
    if not ok:
        return False, err

    snap_labels = list(req_row.get("snapshot_label_ids") or [])
    mine = set(viewer_permitted(conn, principal_id))
    if snap_labels and not label_set_readable(snap_labels, mine):
        return False, "approver lacks required label entitlements for this memory"

    snap_epoch = req_row.get("snapshot_epoch")
    t_space = req_row.get("target_space_id")
    if (
        t_space
        and snap_epoch is not None
        and req_row.get("request_kind") in ("upgrade_room_directive", "remove_active")
    ):
        sp = conn.execute("select kind from space where space_id = %s", (t_space,)).fetchone()
        mem_row = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (t_space, principal_id),
        ).fetchone()
        if sp and sp["kind"] == "private" and (not mem_row or int(snap_epoch) < int(mem_row["joined_epoch"])):
            return False, "memory predates your room join epoch"

    src_mid = req_row.get("source_memory_id")
    if src_mid and req_row.get("request_kind") in ("upgrade_room_directive", "remove_active"):
        src_mem = conn.execute("select * from memory where memory_id = %s", (src_mid,)).fetchone()
        if src_mem:
            is_div_mgr = src_mem["scope"] == "division" and can(
                conn, principal_id, "memory.manage", division_id=src_mem.get("division_id")
            )
            if not is_div_mgr and not can_viewer_read_memory(conn, dict(src_mem), principal_id, mine=mine):
                return False, "not authorized to read the source memory"
    return True, None
