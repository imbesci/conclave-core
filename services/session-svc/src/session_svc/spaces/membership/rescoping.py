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

from session_svc.governance.compliance.wall_crossings import has_active_wall_crossing
from session_svc.spaces.epochs import start_new_epoch
from session_svc.spaces.membership.lookups import evict_entra_group_cache
from session_svc.spaces.membership.task_context import _event


def group_add_is_revocation(conn, group_ids) -> bool:
    """Return True if gaining any group in ``group_ids`` matches a ``label.none_of`` exclusion (P1-H7)."""
    clean = sorted({str(g).strip() for g in group_ids if g and str(g).strip()})
    if not clean:
        return False
    row = conn.execute(
        "select exists (select 1 from label where none_of && %s::text[]) as hit",
        (clean,),
    ).fetchone()
    return bool(row and row["hit"])


def _rescope_spaces(
    conn,
    principal_flags: dict[str, dict[str, bool]],
    changed: list[dict],
    spaces,
    by_space: dict[str, list[str]],
    people: dict[str, dict],
    groups_map: dict[str, set[str]],
) -> None:
    from session_svc.access.viewer_access.cancelling import cancel_member_work_in_space
    from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member

    for space in spaces:
        sid = space["space_id"]
        admission = space.get("admission") or []
        member_pids = sorted(set(by_space.get(sid, [])))
        space_reason: str | None = None
        any_evicted = False

        for pid in member_pids:
            f = principal_flags[pid]
            person = people.get(pid)
            p_groups = groups_map.get(pid, set())
            b_changed = bool(f.get("barrier_added") or f.get("barrier_removed"))
            other_barriers = space_member_barriers(conn, sid, exclude=pid)

            if space["kind"] == "division":
                qualifies = meets_admission(p_groups, admission)
                barrier_ok = True
                if b_changed and person:
                    crossed = has_active_wall_crossing(conn, pid, sid)
                    barrier_ok = authorize_join(
                        person,
                        space,
                        other_barriers,
                        qualifies,
                        has_wall_crossing=crossed,
                        conflict_pairs=barrier_conflicts(conn),
                    ).allowed
                if not qualifies or not barrier_ok:
                    conn.execute(
                        "delete from space_member where space_id = %s and principal_id = %s",
                        (sid, pid),
                    )
                    disable_bindings_for_removed_member(conn, sid, pid)
                    cancel_member_work_in_space(conn, sid, pid)
                    changed.append({"space_id": sid, "removed": True, "principal_id": pid})
                continue

            if space["kind"] == "private" and person:
                qualifies = (not admission) or meets_admission(p_groups, admission)
                barrier_ok = True
                if b_changed:
                    crossed = has_active_wall_crossing(conn, pid, sid)
                    barrier_ok = authorize_join(
                        person,
                        space,
                        other_barriers,
                        qualifies,
                        has_wall_crossing=crossed,
                        conflict_pairs=barrier_conflicts(conn),
                    ).allowed
                if not qualifies or not barrier_ok:
                    conn.execute(
                        "delete from space_member where space_id = %s and principal_id = %s",
                        (sid, pid),
                    )
                    disable_bindings_for_removed_member(conn, sid, pid)
                    cancel_member_work_in_space(conn, sid, pid)
                    any_evicted = True
                    space_reason = "revocation"
                    continue

            if f.get("revocation"):
                space_reason = "revocation"
            elif space_reason is None:
                space_reason = "entitlement_added"

        if space["kind"] == "division":
            continue
        if space_reason is not None:
            info = start_new_epoch(conn, space, space_reason)
            if space_reason == "revocation":
                _event(
                    conn,
                    sid,
                    info["epoch"],
                    "Access changed · running tasks stopped and agents restarted",
                )
            entry: dict[str, Any] = {"space_id": sid, "epoch": info["epoch"]}
            if any_evicted:
                entry["removed"] = True
            changed.append(entry)


def rescope_principals_batch(
    conn,
    principal_flags: dict[str, dict[str, bool]],
    *,
    stamp_entitlement_ts: bool = True,
) -> list[dict]:
    """Rescope every space touched by a batch of changed principals at most ONCE per space."""
    active_pids = sorted(pid for pid, f in principal_flags.items() if f.get("changed"))
    if not active_pids:
        return []
    changed: list[dict] = []
    spaces = conn.execute(
        """select s.* from space s
           where exists (
             select 1 from space_member m where m.space_id = s.space_id and m.principal_id = any(%s)
           )
           order by s.space_id for update""",
        (active_pids,),
    ).fetchall()
    members_rows = conn.execute(
        "select space_id, principal_id from space_member where principal_id = any(%s)",
        (active_pids,),
    ).fetchall()
    by_space: dict[str, list[str]] = {}
    for r in members_rows:
        by_space.setdefault(r["space_id"], []).append(r["principal_id"])

    people: dict[str, dict] = {}
    groups_map: dict[str, set[str]] = {}
    for pid in active_pids:
        raw_p = conn.execute("select * from principal where principal_id = %s", (pid,)).fetchone()
        if raw_p:
            people[pid] = {**dict(raw_p), "barriers": barriers_of(conn, pid)}
        groups_map[pid] = groups_of(conn, pid)

    _rescope_spaces(conn, principal_flags, changed, spaces, by_space, people, groups_map)

    if stamp_entitlement_ts:
        for pid in active_pids:
            conn.execute(
                "update principal set entitlements_updated_at = now() where principal_id = %s",
                (pid,),
            )
            evict_entra_group_cache(conn, principal_id=pid)
    return changed


def _rescope_principal_spaces(
    conn,
    principal_id: str,
    reason: str,
    *,
    barrier_changed: bool = False,
    stamp_entitlement_ts: bool = True,
) -> list[dict]:
    """Re-scope every space a person belongs to after an entitlement or barrier change.

    Locks spaces in deterministic ``space_id`` order to prevent deadlocks, and re-checks Cedar barriers and
    admission policies on BOTH division spaces AND deal-bound private rooms (H1).
    """
    changed: list[dict] = []
    raw_person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    person = {**dict(raw_person), "barriers": barriers_of(conn, principal_id)} if raw_person else None
    p_groups = groups_of(conn, principal_id)
    spaces = conn.execute(
        """select s.* from space s join space_member m using (space_id)
           where m.principal_id = %s
           order by s.space_id for update of s""",
        (principal_id,),
    ).fetchall()
    for space in spaces:
        other_barriers = space_member_barriers(conn, space["space_id"], exclude=principal_id)
        admission = space.get("admission") or []
        if space["kind"] == "division":
            qualifies = meets_admission(p_groups, admission)
            barrier_ok = True
            if barrier_changed and person:
                crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
                barrier_ok = authorize_join(
                    person,
                    space,
                    other_barriers,
                    qualifies,
                    has_wall_crossing=crossed,
                    conflict_pairs=barrier_conflicts(conn),
                ).allowed
            if not qualifies or not barrier_ok:
                from session_svc.access.viewer_access.cancelling import cancel_member_work_in_space
                from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = %s",
                    (space["space_id"], principal_id),
                )
                disable_bindings_for_removed_member(conn, space["space_id"], principal_id)
                cancel_member_work_in_space(conn, space["space_id"], principal_id)
                changed.append({"space_id": space["space_id"], "removed": True})
            continue
        if space["kind"] == "private" and person:
            qualifies = (not admission) or meets_admission(p_groups, admission)
            barrier_ok = True
            if barrier_changed:
                crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
                barrier_ok = authorize_join(
                    person,
                    space,
                    other_barriers,
                    qualifies,
                    has_wall_crossing=crossed,
                    conflict_pairs=barrier_conflicts(conn),
                ).allowed
            if not qualifies or not barrier_ok:
                from session_svc.access.viewer_access.cancelling import cancel_member_work_in_space
                from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = %s",
                    (space["space_id"], principal_id),
                )
                disable_bindings_for_removed_member(conn, space["space_id"], principal_id)
                cancel_member_work_in_space(conn, space["space_id"], principal_id)
                info = start_new_epoch(conn, space, "revocation")
                _event(
                    conn,
                    space["space_id"],
                    info["epoch"],
                    "Access changed · running tasks stopped and agents restarted",
                )
                changed.append({"space_id": space["space_id"], "removed": True, "epoch": info["epoch"]})
                continue
        info = start_new_epoch(conn, space, reason)
        if reason == "revocation":
            _event(
                conn,
                space["space_id"],
                info["epoch"],
                "Access changed · running tasks stopped and agents restarted",
            )
        changed.append({"space_id": space["space_id"], "epoch": info["epoch"]})
    if stamp_entitlement_ts:
        conn.execute(
            "update principal set entitlements_updated_at = now() where principal_id = %s",
            (principal_id,),
        )
        evict_entra_group_cache(conn, principal_id=principal_id)
    return changed
