from __future__ import annotations

from typing import Any

from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    barriers_of,
    groups_of,
    meets_admission,
    space_member_barriers,
)

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def _is_bridged_space(conn, space_id: str) -> bool:
    """True if the space has ANY enabled external channel bridge (Teams, Slack, etc.) — L1."""
    return (
        conn.execute(
            """select 1 from channel_binding
               where space_id = %s and enabled and deleted_at is null
               limit 1""",
            (space_id,),
        ).fetchone()
        is not None
    )


def share_barriers_compatible(conn, owner_id: str, recipient_id: str) -> bool:
    """Verify no ethical-wall barrier conflict exists between ``owner_id`` and ``recipient_id`` (M4)."""
    if owner_id == recipient_id:
        return True
    b_owner = set(barriers_of(conn, owner_id))
    b_rec = set(barriers_of(conn, recipient_id))
    if not b_owner or not b_rec:
        return True
    conflicts = barrier_conflicts(conn)
    for bo in b_owner:
        for br in b_rec:
            if (bo, br) in conflicts or (br, bo) in conflicts:
                return False
    return True


def member_divisions(conn, viewer: str, person: dict[str, Any] | None = None) -> set[str]:
    """Divisions a viewer holds permanent barrier-valid membership/admission in (no admin bypass, no wall-crossing guest bleed — L7)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    g = set(groups_of(conn, viewer))
    conflicts = barrier_conflicts(conn)
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall()
    spaces_by_div: dict[str, list[dict[str, Any]]] = {}
    for sp in div_spaces:
        spaces_by_div.setdefault(sp["division_id"], []).append(dict(sp))

    person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}

    def _barrier_ok_for_space(sp: dict[str, Any], qualifies: bool) -> bool:
        barriers = space_member_barriers(conn, sp["space_id"])
        return authorize_join(
            person_b, sp, barriers, qualifies, has_wall_crossing=False, conflict_pairs=conflicts
        ).allowed

    divs: set[str] = set()
    for r in conn.execute(
        """
        select distinct s.*
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s
          and s.kind = 'division'
          and s.division_id is not null
          and not exists (
            select 1 from wall_crossing wc
            where wc.space_id = s.space_id
              and wc.principal_id = sm.principal_id
              and wc.revoked_at is null
              and wc.expires_at > now()
          )
        """,
        (viewer,),
    ).fetchall():
        sp_dict = dict(r)
        if _barrier_ok_for_space(sp_dict, True):
            divs.add(sp_dict["division_id"])

    for d in conn.execute("select division_id, group_ids from division").fetchall():
        did = d["division_id"]
        if did in divs:
            continue
        if set(d["group_ids"] or []) & g:
            cand_spaces = spaces_by_div.get(did) or []
            if not cand_spaces or any(_barrier_ok_for_space(sp, True) for sp in cand_spaces):
                divs.add(did)
    for sp in div_spaces:
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        if _barrier_ok_for_space(dict(sp), qualifies):
            divs.add(sp["division_id"])
    return divs


def _private_room_allowed_divisions(conn, space_id: str, fallback_user: str) -> set[str]:
    """Scope x Room intersection: divisions ALL active non-service members hold barrier-valid access to."""
    members = conn.execute(
        """
        select sm.principal_id
        from space_member sm
        join principal p on p.principal_id = sm.principal_id
        where sm.space_id = %s and p.active and not p.is_service
        """,
        (space_id,),
    ).fetchall()
    mids = [m["principal_id"] for m in members] or [fallback_user]
    div_sets = [member_divisions(conn, mid) for mid in mids]
    return set.intersection(*div_sets) if div_sets else set()
