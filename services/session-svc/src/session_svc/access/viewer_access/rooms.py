from __future__ import annotations

from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def require_active_principal(conn, principal_id: str, *, allow_service: bool = False) -> dict:
    """Return the principal row if it exists and is active; otherwise 404 (missing) or 403 (inactive)."""
    person = conn.execute(
        "select * from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not person:
        raise HTTPException(404, "unknown principal")
    if not person.get("active", True) or (person.get("is_service") and not allow_service):
        raise HTTPException(403, "account is inactive")
    if person.get("entry_denied"):
        raise HTTPException(403, "missing required site access group")
    return person


def room_scope(
    conn,
    space_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
    not_member_detail: str = "unknown space",
    with_labels: bool = True,
    expire_all_in_space: bool = False,
) -> tuple[dict, int, set[int]]:
    """The room, the first epoch ``viewer`` may see in it, and the labels they can read."""
    row = conn.execute(
        """
        select s.*,
               p.principal_id as _p_id,
               p.active as _p_active,
               p.entry_denied as _p_entry_denied,
               sm.joined_epoch as _joined_epoch,
               exists (
                 select 1 from wall_crossing wc
                 where wc.space_id = %s and wc.status = 'approved' and wc.expires_at <= now()
                   and (%s or wc.principal_id = %s)
               ) as _has_overdue_wc
        from (select 1) _d
        left join principal p on p.principal_id = %s
        left join space s on s.space_id = %s
        left join space_member sm on sm.space_id = %s and sm.principal_id = %s
        """,
        (space_id, expire_all_in_space, viewer, viewer, space_id, space_id, viewer),
    ).fetchone()
    if not row or row["_p_id"] is None:
        raise HTTPException(404, "unknown space")
    if row["_p_active"] is False:
        raise HTTPException(403, "account is inactive")
    if row["_p_entry_denied"]:
        raise HTTPException(403, "missing required site access group")
    if row.get("space_id") is None:
        raise HTTPException(404, "unknown space")
    has_overdue_wc = bool(row.pop("_has_overdue_wc"))
    joined_epoch = row.pop("_joined_epoch")
    row.pop("_p_id")
    row.pop("_p_active")
    row.pop("_p_entry_denied")
    space = row
    if has_overdue_wc:
        if expire_all_in_space:
            expire_wall_crossings(conn, space_id=space_id)
        else:
            expire_wall_crossings(conn, space_id=space_id, principal_id=viewer)
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        joined_epoch = member["joined_epoch"] if member else None
    if joined_epoch is None:
        raise HTTPException(not_member_status, not_member_detail)
    min_epoch = int(joined_epoch) if space["kind"] == "private" else 0
    mine = set(viewer_permitted(conn, viewer)) if with_labels else set()
    return space, min_epoch, mine


def own_rooms_scope(conn, viewer: str) -> set[int]:
    """For a list across all rooms ``viewer`` is in: the labels they can read, once overdue access is gone from every
    room. The query itself keeps to their ``space_member`` rows, with ``joined_epoch`` in private rooms."""
    require_active_principal(conn, viewer)
    expire_wall_crossings(conn, principal_id=viewer)
    return set(viewer_permitted(conn, viewer))
