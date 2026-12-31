from __future__ import annotations

from typing import Any

from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission
from fastapi import HTTPException

from session_svc.access.permissions import can, permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing


def require_active_human(conn, principal_id: str) -> dict[str, Any]:
    try:
        person = require_active_principal(conn, principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive or unauthorized") from exc
        raise
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return person


def viewer_divisions(conn, viewer: str, person: dict[str, Any] | None = None) -> set[str]:
    """Divisions a viewer holds barrier-valid access to (membership, barrier-checked admission, or admin role)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    managed = permission_scopes(conn, viewer, "calculators.manage") | permission_scopes(
        conn, viewer, "calculators.approve"
    )
    if "*" in managed:
        rows = conn.execute("select division_id from division").fetchall()
        return {r["division_id"] for r in rows}
    divs: set[str] = set(managed)
    for r in conn.execute(
        """
        select distinct s.division_id
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.kind = 'division' and s.division_id is not null
        """,
        (viewer,),
    ).fetchall():
        divs.add(r["division_id"])
    g = set(groups_of(conn, viewer))
    conflicts = barrier_conflicts(conn)
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall()
    spaces_by_div: dict[str, list[dict[str, Any]]] = {}
    for sp in div_spaces:
        spaces_by_div.setdefault(sp["division_id"], []).append(dict(sp))

    def _barrier_ok_for_space(sp: dict[str, Any], qualifies: bool) -> bool:
        from conclave_policy import barriers_of, space_member_barriers

        barriers = space_member_barriers(conn, sp["space_id"])
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
        return authorize_join(
            person_b, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=conflicts
        ).allowed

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


def viewer_spaces(conn, viewer: str) -> set[str]:
    return {
        r["space_id"]
        for r in conn.execute(
            "select space_id from space_member where principal_id = %s", (viewer,)
        ).fetchall()
    }


def viewer_space_memberships(conn, viewer: str) -> dict[str, tuple[str, int]]:
    """Map space_id -> (space_kind, joined_epoch) for all spaces ``viewer`` belongs to."""
    return {
        r["space_id"]: (r["kind"], int(r["joined_epoch"]))
        for r in conn.execute(
            """
            select sm.space_id, sm.joined_epoch, s.kind
            from space_member sm
            join space s on s.space_id = sm.space_id
            where sm.principal_id = %s
            """,
            (viewer,),
        ).fetchall()
    }


def can_read_calculator(
    conn,
    calc: dict[str, Any],
    viewer: str,
    *,
    v_divs: set[str] | None = None,
    v_groups: set[str] | None = None,
    v_spaces: set[str] | None = None,
    v_space_memberships: dict[str, tuple[str, int]] | None = None,
) -> bool:
    scope = calc["scope"]
    if scope == "personal":
        return calc["owner_id"] == viewer
    if scope == "global":
        return True
    if scope == "space":
        if v_space_memberships is not None:
            info = v_space_memberships.get(calc["space_id"])
            if not info:
                return False
            sp_kind, joined_ep = info
            return not (sp_kind == "private" and int(calc.get("created_epoch") or 0) < joined_ep)
        if v_spaces is not None and calc["space_id"] not in v_spaces:
            return False
        mem = conn.execute(
            """
            select sm.joined_epoch, s.kind
            from space_member sm
            join space s on s.space_id = sm.space_id
            where sm.space_id = %s and sm.principal_id = %s
            """,
            (calc["space_id"], viewer),
        ).fetchone()
        if not mem:
            return False
        return not (
            mem["kind"] == "private" and int(calc.get("created_epoch") or 0) < int(mem["joined_epoch"])
        )
    if scope == "group":
        groups = set(v_groups) if v_groups is not None else set(groups_of(conn, viewer))
        if calc["group_id"] in groups:
            return True
        return can(conn, viewer, "calculators.manage")
    if scope == "division":
        divs = v_divs if v_divs is not None else viewer_divisions(conn, viewer)
        return calc["division_id"] in divs
    return False


def can_manage_calculator(conn, calc: dict[str, Any], actor: str) -> bool:
    """Whether ``actor`` can edit metadata / disable discovery / archive ``calc``.

    Note: for shared calculators (`space`, `group`, `division`, `global`), publishing new formula versions or
    turning `agent_discoverable` ON still routes through the Temporal promotion workflow.
    """
    scope = calc["scope"]
    if scope == "personal":
        return calc["owner_id"] == actor
    if scope == "global":
        return can(conn, actor, "calculators.manage")
    if scope == "division":
        return can(conn, actor, "calculators.manage", division_id=calc["division_id"])
    if scope == "group":
        return can(conn, actor, "calculators.manage")
    if scope == "space":
        sp = conn.execute(
            "select division_id, kind from space where space_id = %s", (calc["space_id"],)
        ).fetchone()
        if not sp:
            return False
        if sp["kind"] == "division" and sp.get("division_id"):
            return can(conn, actor, "calculators.manage", division_id=sp["division_id"])
        return can(conn, actor, "calculators.manage")
    return False
