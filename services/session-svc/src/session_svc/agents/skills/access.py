from __future__ import annotations

from conclave_labels import label_set_readable
from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission, viewer_permitted
from conclave_service import require_caller_roles
from fastapi import HTTPException

from session_svc.access.permissions import can, permission_scopes
from session_svc.files.room_files import log_reads
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


MAX_PARAM_VALUES = 20


MAX_PARAM_VALUE_CHARS = 500


MAX_RENDERED_PROMPT_CHARS = 16_000


def _require_active(conn, principal_id: str) -> dict:
    from session_svc.access.viewer_access.rooms import require_active_principal

    try:
        p = require_active_principal(conn, principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive or unauthorized") from exc
        raise
    if p.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return p


def _viewer_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a viewer holds barrier-valid access to (membership, barrier-checked admission, or admin role)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    managed = permission_scopes(conn, viewer, "skills.manage")
    if "*" in managed:
        rows = conn.execute("select division_id from division").fetchall()
        return {r["division_id"] for r in rows}
    divs: set[str] = set(managed)
    for r in conn.execute(
        """
        select distinct s.division_id
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.division_id is not null
        """,
        (viewer,),
    ).fetchall():
        divs.add(r["division_id"])
    g = groups_of(conn, viewer)
    for sp in conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall():
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        from conclave_policy import barriers_of, space_member_barriers

        barriers = space_member_barriers(conn, sp["space_id"])
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
        if authorize_join(
            person_b,
            sp,
            barriers,
            qualifies,
            has_wall_crossing=crossed,
            conflict_pairs=barrier_conflicts(conn),
        ).allowed:
            divs.add(sp["division_id"])
    return divs


def may_read_draft(conn, item: dict, viewer: str) -> bool:
    """Whether somebody may still read what an agent wrote this skill or workflow from. Always so for what a person wrote."""
    labels = item.get("label_ids")
    return not labels or label_set_readable(labels, viewer_permitted(conn, viewer))


def log_skill(conn, task: dict, sk: dict) -> None:
    """Note that a run works from this skill, and so has read what it was written from."""
    ev = {
        "kind": "skill",
        "skill_id": sk["skill_id"],
        "slug": sk["slug"],
        "scope": sk["scope"],
        "title": sk["name"],
    }
    log_reads(conn, task, "skills", [(sk["skill_id"], sk["label_ids"], ev)])


def _can_read_skill(conn, sk: dict, viewer: str, viewer_divs: set[str] | None = None) -> bool:
    scope = sk["scope"]
    if scope == "global":
        return True
    if scope == "personal":
        return sk["owner_id"] == viewer and may_read_draft(conn, sk, viewer)
    if scope == "division":
        divs = viewer_divs if viewer_divs is not None else _viewer_divisions(conn, viewer)
        return sk["division_id"] in divs
    return False


def _can_manage_skill(
    conn,
    sk: dict,
    actor: str,
    *,
    is_platform_admin: bool | None = None,
    div_admin_scopes: set[str] | None = None,
    viewer_divs: set[str] | None = None,
) -> bool:
    scope = sk["scope"]
    is_plat = can(conn, actor, "skills.manage") if is_platform_admin is None else is_platform_admin
    if scope == "global":
        return is_plat
    if scope == "personal":
        return sk["owner_id"] == actor
    if scope == "division":
        div_id = sk["division_id"]
        if is_plat:
            return True
        if div_admin_scopes is not None:
            if "*" in div_admin_scopes or (div_id and div_id in div_admin_scopes):
                return True
        elif can(conn, actor, "skills.manage", div_id):
            return True
        divs = viewer_divs if viewer_divs is not None else _viewer_divisions(conn, actor)
        return sk["created_by"] == actor and div_id in divs
    return False


def _skill_allowed_in_space(sk: dict, space: dict, actor: str) -> bool:
    """Apply the exact same space visibility rule as agent tasks."""
    scope = sk["scope"]
    if scope == "global":
        return True
    if scope == "division":
        return (
            space["kind"] == "division"
            and bool(space.get("division_id"))
            and sk["division_id"] == space["division_id"]
        )
    if scope == "personal":
        return space["kind"] == "personal" and sk["owner_id"] == actor
    return False
