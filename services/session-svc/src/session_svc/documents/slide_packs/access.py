from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    barriers_of,
    groups_of,
    meets_admission,
    space_member_barriers,
    viewer_permitted,
)
from fastapi import HTTPException

from session_svc.access.permissions import can, permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.documents.slide_packs.schemas import ScopeKind
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing


def _require_active_human(conn, principal_id: str) -> dict:
    try:
        p = require_active_principal(conn, principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive or unauthorized") from exc
        raise
    if p.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return p


def _member_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a principal holds barrier-valid membership or admission to (pure membership, no admin bypass).

    Mirrors `calculators.library.access.viewer_divisions` barrier evaluation using `barriers_of`,
    `space_member_barriers`, `barrier_conflicts`, and `authorize_join(...).allowed` (C3).
    """
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    divs: set[str] = set()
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

    g = groups_of(conn, viewer)
    conflicts = barrier_conflicts(conn)
    person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall()
    spaces_by_div: dict[str, list[dict[str, Any]]] = {}
    for sp in div_spaces:
        spaces_by_div.setdefault(sp["division_id"], []).append(dict(sp))

    def _barrier_ok(sp: dict[str, Any], qualifies: bool) -> bool:
        barriers = space_member_barriers(conn, sp["space_id"])
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        return authorize_join(
            person_b, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=conflicts
        ).allowed

    for d in conn.execute("select division_id, group_ids from division").fetchall():
        did = d["division_id"]
        if did in divs:
            continue
        if set(d["group_ids"] or []) & g:
            cand_spaces = spaces_by_div.get(did) or []
            if not cand_spaces or any(_barrier_ok(sp, True) for sp in cand_spaces):
                divs.add(did)

    for sp in div_spaces:
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        if _barrier_ok(dict(sp), qualifies):
            divs.add(sp["division_id"])
    return divs


def _viewer_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a human viewer may browse in the catalog (membership/admission plus managed admin scopes)."""
    divs = _member_divisions(conn, viewer, person)
    managed = permission_scopes(conn, viewer, "slide_packs.manage")
    if "*" in managed:
        return {r["division_id"] for r in conn.execute("select division_id from division").fetchall()}
    return divs | managed


def _viewer_space_memberships(conn, viewer: str) -> dict[str, tuple[str, int]]:
    rows = conn.execute(
        """
        select s.space_id, s.kind, coalesce(sm.joined_epoch, 0) as joined_epoch
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.archived_at is null
        """,
        (viewer,),
    ).fetchall()
    return {r["space_id"]: (str(r["kind"]), int(r["joined_epoch"] or 0)) for r in rows}


def _can_manage_scope(
    conn,
    actor: str,
    scope: ScopeKind,
    *,
    division_id: str | None = None,
    group_id: str | None = None,
    space_id: str | None = None,
) -> bool:
    """Authorization matching `can_manage_calculator` in `calculators.library.access` (M1, M2):
    - `global` & `group`: firm-wide `slide_packs.manage` (prevents division admin overriding shared group across divisions).
    - `division`: `slide_packs.manage` for that division (or firm-wide).
    - `space`:
      * `personal`: the personal space's owner (only member).
      * `division`: `slide_packs.manage` for that space's division.
      * `private`: firm-wide `slide_packs.manage` AND active membership in the private room (zero-god-mode + prevents
        arbitrary room members from hijacking other members' decks).
    """
    if scope == "global":
        return can(conn, actor, "slide_packs.manage")
    if scope == "division":
        return bool(division_id) and can(conn, actor, "slide_packs.manage", division_id)
    if scope == "group":
        return bool(group_id) and can(conn, actor, "slide_packs.manage")
    if scope == "space":
        if not space_id:
            return False
        sp = conn.execute(
            "select * from space where space_id = %s and archived_at is null", (space_id,)
        ).fetchone()
        if not sp:
            return False
        if sp["kind"] == "division":
            return bool(sp.get("division_id")) and can(conn, actor, "slide_packs.manage", sp["division_id"])
        mem = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (space_id, actor),
        ).fetchone()
        if mem is None:
            return False
        if sp["kind"] == "personal":
            return True
        return can(conn, actor, "slide_packs.manage")
    return False


def _visible_pack_for_viewer(
    conn,
    pack_id: str,
    viewer: str,
    person: dict[str, Any],
    *,
    for_update: bool = False,
) -> dict[str, Any]:
    """Fetch a non-archived pack only if visible to `viewer` under scope, private-room epoch, and label rules (H2).

    Missing and invisible packs both raise 404 to prevent existence oracles.
    """
    lock = " for update" if for_update else ""
    row = conn.execute(
        f"select * from slide_pack where pack_id = %s and archived_at is null{lock}",
        (pack_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "slide pack not found")
    rd = dict(row)
    sc = rd["scope"]
    if sc == "division":
        if rd["division_id"] not in _viewer_divisions(conn, viewer, person):
            raise HTTPException(404, "slide pack not found")
    elif sc == "group":
        if rd["group_id"] not in set(groups_of(conn, viewer)) and not can(conn, viewer, "slide_packs.manage"):
            raise HTTPException(404, "slide pack not found")
    elif sc == "space":
        mems = _viewer_space_memberships(conn, viewer)
        info = mems.get(rd["space_id"])
        if not info:
            raise HTTPException(404, "slide pack not found")
        sp_kind, joined_ep = info
        if sp_kind == "private" and int(rd.get("created_epoch") or 0) < joined_ep:
            raise HTTPException(404, "slide pack not found")
    if rd.get("label_ids") and not label_set_readable(rd["label_ids"], viewer_permitted(conn, viewer)):
        raise HTTPException(404, "slide pack not found")
    return rd
