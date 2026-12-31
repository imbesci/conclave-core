from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.memory.sharing_barriers import member_divisions, share_barriers_compatible


def _personal_min_non_revoked_epoch(conn, space_id: str, max_epoch: int) -> int:
    rev = conn.execute(
        """select max(epoch) as rev_ep from epoch
           where space_id = %s and epoch < %s and end_reason = 'revocation'""",
        (space_id, int(max_epoch)),
    ).fetchone()
    return (int(rev["rev_ep"]) + 1) if (rev and rev["rev_ep"] is not None) else 1


def can_viewer_read_memory(
    conn,
    mem: dict[str, Any],
    viewer: str,
    *,
    space: dict[str, Any] | None = None,
    min_epoch: int = 0,
    mine: set[int] | None = None,
) -> bool:
    """Live authorization check for reading a single memory row (Governance UI, citations, edits)."""
    permitted = mine if mine is not None else set(viewer_permitted(conn, viewer))
    if not label_set_readable(mem.get("label_ids") or [], permitted):
        return False
    scope = mem.get("scope") or "space"
    if scope == "personal":
        if mem.get("owner_id") == viewer:
            return True
        sh = conn.execute(
            """select sh.owner_id from memory_share sh
               join principal p on p.principal_id = sh.owner_id
               where sh.memory_id = %s and sh.recipient_id = %s
                 and sh.status in ('offered', 'accepted', 'muted')
                 and p.active and not p.is_service
               limit 1""",
            (mem["memory_id"], viewer),
        ).fetchone()
        return sh is not None and share_barriers_compatible(conn, sh["owner_id"], viewer)
    if scope == "session":
        if mem.get("owner_id") == viewer:
            return True
        if space and mem.get("space_id") == space["space_id"]:
            if space["kind"] == "private" and int(mem.get("epoch") or 0) < min_epoch:
                return False
            return mem.get("owner_id") == viewer
        return False
    if scope == "space":
        sid = mem.get("space_id")
        if not sid:
            return False
        sp = (
            space
            if (space and space["space_id"] == sid)
            else conn.execute("select * from space where space_id = %s", (sid,)).fetchone()
        )
        if not sp:
            return False
        m_row = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (sid, viewer),
        ).fetchone()
        if not m_row:
            return False
        eff_min = max(min_epoch, int(m_row["joined_epoch"])) if sp["kind"] == "private" else 0
        return int(mem.get("epoch") or 0) >= eff_min
    if scope == "division":
        div_id = mem.get("division_id")
        if not div_id:
            return False
        return div_id in member_divisions(conn, viewer)
    return False
