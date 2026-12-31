from __future__ import annotations

from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission
from fastapi import HTTPException

from session_svc.governance.compliance.wall_crossings import has_active_wall_crossing
from session_svc.spaces.membership.lookups import _principal, _space_barriers


def check_cross_division_room_allowed(
    conn, member_ids: list[str], *, space_id: str | None = None
) -> tuple[bool, str | None]:
    """Enforce ``division.allow_cross_division_rooms = false`` on private multi-person rooms.

    Distinguishes division membership using each division's distinctive groups (excluding firmwide groups
    shared across multiple divisions, e.g. ``research``), so teammates within the same restricted division
    can always collaborate while cross-division rooms are blocked unless a wall-crossing covers the invitee.
    """
    unique_members = list(dict.fromkeys(m for m in member_ids if m))
    if len(unique_members) < 2:
        return True, None
    divs = conn.execute("select division_id, group_ids, allow_cross_division_rooms from division").fetchall()
    restricted = [d for d in divs if not d.get("allow_cross_division_rooms", True)]
    if not restricted:
        return True, None
    group_freq: dict[str, int] = {}
    for d in divs:
        for g in set(d.get("group_ids") or []):
            group_freq[g] = group_freq.get(g, 0) + 1
    member_groups = {pid: groups_of(conn, pid) for pid in unique_members}
    for d in restricted:
        all_g = set(d.get("group_ids") or [])
        if not all_g:
            continue
        distinctive = {g for g in all_g if group_freq.get(g, 0) == 1} or all_g
        in_div = {pid for pid in unique_members if member_groups[pid] & distinctive}
        out_div = [pid for pid in unique_members if pid not in in_div]
        if in_div and out_div:
            if space_id and all(has_active_wall_crossing(conn, pid, space_id) for pid in out_div):
                continue
            return False, "cross-division private rooms are disabled by division policy"
    return True, None


def _admit(conn, space: dict, principal_id: str) -> None:
    """Admission: active user check + Cedar barrier rules (with active wall-crossings) + declared space admission."""
    person = _principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(
            403,
            {
                "error": "admission_denied",
                "principal_id": principal_id,
                "reason": "service principals cannot join spaces",
            },
        )
    if not person.get("active", True):
        raise HTTPException(
            403, {"error": "admission_denied", "principal_id": principal_id, "reason": "account is inactive"}
        )
    barriers = _space_barriers(conn, space["space_id"])
    admission = space.get("admission") or []
    if space.get("kind") == "division":
        qualifies = meets_admission(groups_of(conn, principal_id), admission)
    else:
        qualifies = (not admission) or meets_admission(groups_of(conn, principal_id), admission)
    crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
    decision = authorize_join(
        person,
        space,
        barriers,
        qualifies,
        has_wall_crossing=crossed,
        conflict_pairs=barrier_conflicts(conn),
    )
    if not decision.allowed:
        raise HTTPException(
            403, {"error": "admission_denied", "principal_id": principal_id, "reason": decision.reason}
        )
