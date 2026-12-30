"""Shared domain helpers for spaces, membership, scope intersection, and principal rescoping."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from conclave_policy import (
    authorize_join,
    barriers_of,
    groups_of,
    meets_admission,
    space_member_barriers,
)
from conclave_service import new_id, require_caller_roles
from fastapi import HTTPException

from .compliance import has_active_wall_crossing
from .config_common import barrier_conflicts
from .epochs import start_new_epoch
from .live import hub

_AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

log = logging.getLogger("conclave.session")

#: A file ``a`` from a subagent ``t`` that failed or was cancelled. It may be half done, so people aren't offered it. The
#: lineage in ``compliance`` still shows it: that is the record of what happened.
LEFT_BY_UNFINISHED_CHILD = "(t.parent_task_id is not null and t.status in ('failed', 'cancelled'))"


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


def seed_legacy_scalar_barrier(conn, pid: str) -> None:
    """Ensure any legacy ``principal.barrier`` scalar value is present in ``principal_barrier`` before mutating it."""
    row = conn.execute(
        "select lower(btrim(barrier)) as b from principal where principal_id = %s",
        (pid,),
    ).fetchone()
    if row and row["b"]:
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               select %s, %s, 'legacy'
               where not exists (
                 select 1 from principal_barrier
                 where principal_id = %s and lower(btrim(barrier)) = %s
               )
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, row["b"], pid, row["b"]),
        )


def assert_no_self_conflicting_barriers(
    conn, barriers: set[str], *, prior_barriers: set[str] | None = None
) -> None:
    """Reject introducing a conflicting ethical barrier pair on the same principal (M4: allow unchanged pre-existing pairs)."""
    if len(barriers) < 2:
        return
    conflicts = barrier_conflicts(conn)
    prior_norm = {b.strip().lower() for b in (prior_barriers or ()) if b and b.strip()}
    norm = sorted({b.strip().lower() for b in barriers if b and b.strip()})
    for i, a in enumerate(norm):
        for b in norm[i + 1 :]:
            pair = (a, b) if a < b else (b, a)
            if pair in conflicts:
                if prior_norm and a in prior_norm and b in prior_norm:
                    continue
                raise HTTPException(
                    409,
                    f"principal cannot hold conflicting ethical barriers ({a}, {b}) simultaneously",
                )


def table_barriers_of(
    conn, pid: str, *, sources: tuple[str, ...] | None = None, exclude_sources: tuple[str, ...] | None = None
) -> set[str]:
    """Read barriers strictly from ``principal_barrier`` (never from the trigger-derived scalar mirror)."""
    if sources is not None:
        rows = conn.execute(
            "select lower(btrim(barrier)) as b from principal_barrier where principal_id = %s and source = any(%s)",
            (pid, list(sources)),
        ).fetchall()
    elif exclude_sources is not None:
        rows = conn.execute(
            "select lower(btrim(barrier)) as b from principal_barrier where principal_id = %s and not (source = any(%s))",
            (pid, list(exclude_sources)),
        ).fetchall()
    else:
        rows = conn.execute(
            "select lower(btrim(barrier)) as b from principal_barrier where principal_id = %s",
            (pid,),
        ).fetchall()
    return {str(r["b"]) for r in rows if r["b"]}


_DESK_BARRIERS = frozenset({"public", "private"})


def conflicting_barriers_for(conn, desired_set: set[str]) -> set[str]:
    """Return all barrier names declared in ``barrier_conflict`` against any barrier in ``desired_set``."""
    if not desired_set:
        return set()
    conflicts = barrier_conflicts(conn)
    norm = {b.strip().lower() for b in desired_set if b and b.strip()}
    out: set[str] = set()
    for a, b in conflicts:
        if a in norm:
            out.add(b)
        if b in norm:
            out.add(a)
    return out - norm


def effective_barriers_after_directory_sync(
    conn,
    pid: str,
    desired_set: set[str],
    *,
    replace_sources: tuple[str, ...],
    displace_sources: tuple[str, ...] = (),
) -> tuple[set[str], set[str], set[str]]:
    """Compute ``(preserved_barriers, displaced_from_other_dir, displaced_manual_desks)`` for a directory sync (H1, L-c).

    - Replaces rows owned by ``replace_sources`` (e.g. ``('entra', 'legacy')`` or ``('scim', 'legacy')``).
    - Displaces ONLY conflicting barriers from ``displace_sources`` (the peer directory: SCIM vs Entra),
      plus conflicting ``public``/``private`` desk rows from ``manual`` (preserving all hand-set deal walls!).
    - NEVER displaces ``acl_push`` walls or non-conflicting barriers from any other source.
    """
    rows = conn.execute(
        "select lower(btrim(barrier)) as b, source from principal_barrier where principal_id = %s",
        (pid,),
    ).fetchall()
    conflicts = conflicting_barriers_for(conn, desired_set)
    owned = set(replace_sources)
    displace = set(displace_sources)
    preserved: set[str] = set()
    displaced_dir: set[str] = set()
    displaced_manual_desk: set[str] = set()
    for r in rows:
        b, src = str(r["b"]), str(r["source"])
        if not b or src in owned:
            continue
        if src in displace and b in _DESK_BARRIERS and b in conflicts and (desired_set & _DESK_BARRIERS):
            displaced_dir.add(b)
            continue
        if src == "manual" and b in _DESK_BARRIERS and b in conflicts and (desired_set & _DESK_BARRIERS):
            displaced_manual_desk.add(b)
            continue
        preserved.add(b)
    return preserved, displaced_dir, displaced_manual_desk


def sync_principal_barriers(
    conn,
    pid: str,
    desired: list[str],
    *,
    source: str = "manual",
    replace_sources: tuple[str, ...] | None = None,
    displace_sources: tuple[str, ...] = (),
) -> tuple[set[str], bool]:
    """Source-scoped synchronization of ``principal_barrier`` (P1-C1, P1-C2, P1-H9, R3-H1, R3-L-c).

    - Reads the prior set exclusively from ``principal_barrier`` (after migrating any legacy scalar).
    - Preserves rows owned by other sources (``acl_push`` deal walls and hand-set ``manual`` deal walls survive).
    - When ``displace_sources`` is set (Entra <-> SCIM), lets the latest directory source displace a conflicting
      desk barrier from the peer directory (and conflicting manual ``public``/``private``) while ``acl_push``
      conflicts still fail closed with 409.
    - Unconditionally inserts every desired barrier; the DB trigger maintains ``principal.barrier``.
    """
    seed_legacy_scalar_barrier(conn, pid)
    prior_all = table_barriers_of(conn, pid)
    owned = replace_sources if replace_sources is not None else (source,)
    desired_set = {b.strip().lower() for b in desired if b and b.strip()}
    if displace_sources:
        preserved, displaced_dir, displaced_manual_desk = effective_barriers_after_directory_sync(
            conn, pid, desired_set, replace_sources=owned, displace_sources=displace_sources
        )
    else:
        preserved = table_barriers_of(conn, pid, exclude_sources=owned)
        displaced_dir, displaced_manual_desk = set(), set()
    resulting = preserved | desired_set
    assert_no_self_conflicting_barriers(conn, resulting, prior_barriers=prior_all)

    # Remove only stale rows owned by `owned` that are no longer desired.
    if desired_set:
        conn.execute(
            """delete from principal_barrier
               where principal_id = %s and source = any(%s) and not (barrier = any(%s))""",
            (pid, list(owned), sorted(desired_set)),
        )
    else:
        conn.execute(
            "delete from principal_barrier where principal_id = %s and source = any(%s)",
            (pid, list(owned)),
        )
    # Displace conflicting peer-directory barriers (e.g. Entra moving public->private clears stale SCIM public, H1).
    if displaced_dir and displace_sources:
        conn.execute(
            """delete from principal_barrier
               where principal_id = %s and source = any(%s) and barrier = any(%s)""",
            (pid, list(displace_sources), sorted(displaced_dir)),
        )
    if displaced_manual_desk:
        conn.execute(
            """delete from principal_barrier
               where principal_id = %s and source = 'manual' and barrier = any(%s)""",
            (pid, sorted(displaced_manual_desk)),
        )
    # Unconditionally insert every desired barrier under this writer's own `source` (composite PK B1).
    for b in sorted(desired_set):
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               values (%s, %s, %s)
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, b, source),
        )
    after_all = table_barriers_of(conn, pid)
    return prior_all, after_all != prior_all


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
    # 1. Fetch all affected spaces in deterministic lock order (already locked by caller).
    spaces = conn.execute(
        """select s.* from space s
           where exists (
             select 1 from space_member m where m.space_id = s.space_id and m.principal_id = any(%s)
           )
           order by s.space_id for update""",
        (active_pids,),
    ).fetchall()
    # Map space_id -> list of active changed member pids in that space.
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

    from .bridge import disable_bindings_for_removed_member
    from .viewer_access import cancel_member_work_in_space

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
                from .bridge import disable_bindings_for_removed_member
                from .viewer_access import cancel_member_work_in_space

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
                from .bridge import disable_bindings_for_removed_member
                from .viewer_access import cancel_member_work_in_space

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


def evict_entra_group_cache(
    conn,
    *,
    principal_id: str | None = None,
    external_oid: str | None = None,
) -> None:
    """Clear L2 shared Entra group cache and broadcast immediate L1 eviction to all edge replicas."""
    ext_oid = (external_oid or "").strip() or None
    pid = (principal_id or "").strip() or None
    if pid and not ext_oid:
        row = conn.execute("select external_oid from principal where principal_id = %s", (pid,)).fetchone()
        if row and row.get("external_oid"):
            ext_oid = str(row["external_oid"]).strip() or None
    if ext_oid and pid:
        conn.execute(
            "delete from entra_group_cache where external_oid = %s or principal_id = %s",
            (ext_oid, pid),
        )
    elif ext_oid:
        conn.execute("delete from entra_group_cache where external_oid = %s", (ext_oid,))
    elif pid:
        conn.execute("delete from entra_group_cache where principal_id = %s", (pid,))
    if ext_oid or pid:
        hub.publish_auth_evict(conn, external_oid=ext_oid, principal_id=pid)


def _advisory_lock_key(tag: str) -> int:
    return int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:8], "big", signed=True)


def _ensure_personal_space(conn, principal_id: str) -> str:
    space_id = f"personal_{principal_id}"
    existing = conn.execute("select space_id, kind from space where space_id = %s", (space_id,)).fetchone()
    if existing:
        if existing["kind"] != "personal":
            raise HTTPException(409, f"reserved personal space id {space_id!r} corrupted")
        return space_id
    conn.execute(
        "insert into space (space_id, kind, name, created_by) values (%s, 'personal', 'My workspace', %s)",
        (space_id, principal_id),
    )
    conn.execute("insert into space_member values (%s, %s, 1)", (space_id, principal_id))
    space = _space(conn, space_id, for_update=True)
    start_new_epoch(conn, space, None)
    return space_id


def _space(conn, space_id: str, *, for_update: bool = False) -> dict:
    if for_update:
        row = conn.execute("select * from space where space_id = %s for no key update", (space_id,)).fetchone()
    else:
        row = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown space")
    return row


def _principal(conn, principal_id: str) -> dict:
    row = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not row:
        raise HTTPException(404, f"unknown principal {principal_id}")
    return {**dict(row), "barriers": barriers_of(conn, principal_id)}


def _space_barriers(conn, space_id: str) -> list[str]:
    return space_member_barriers(conn, space_id)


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
    divs = conn.execute(
        "select division_id, group_ids, allow_cross_division_rooms from division"
    ).fetchall()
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
            403, {"error": "admission_denied", "principal_id": principal_id, "reason": "service principals cannot join spaces"}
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


def act_as(conn, principal_id: str) -> None:
    """Name who does this in the audit log. One that already says how they did it, such as through an agent, stays."""
    conn.execute(
        """select set_config('conclave.actor', %s, true)
           where not starts_with(coalesce(current_setting('conclave.actor', true), ''), %s)""",
        (principal_id, f"{principal_id} ("),
    )


def rooms_behind(conn, *, runs: list[str] = (), things: list[str] = ()) -> list[str]:
    """The rooms that what these runs (by root task) have read, or what these messages, files, notes and drafts were made
    from, came out of. However many runs ago: an answer comes from what its run read, which may be another answer."""
    return [
        r["space_id"]
        for r in conn.execute(
            """with recursive n (kind, id) as (
                 select 'run', unnest(%s::text[]) union select 'thing', unnest(%s::text[])
                 union
                 select x.kind, x.id from n cross join lateral (
                   select 'thing', object_ref from read_log
                   where n.kind = 'run' and root_task_id = n.id and object_ref ~ '^(msg|art|mem|skl)_'
                   union all
                   select 'thing', r.workflow_id from task w join workflow_run r on r.run_id = w.purpose_ref
                   where n.kind = 'run' and w.task_id = n.id and w.purpose = 'workflow'
                   union all
                   select 'thing', a.copied_from_artifact_id from artifact a
                   where n.kind = 'thing' and a.artifact_id = n.id and a.copied_from_artifact_id is not null
                   union all
                   select 'run', t.root_task_id from task t where n.kind = 'thing' and t.task_id in (
                     select task_id from message where message_id = n.id
                     union all
                     select v.task_id from artifact a join artifact v on v.series_id = a.series_id and v.version <= a.version
                     where a.artifact_id = n.id
                     union all
                     select task_id from memory where memory_id = n.id
                     union all
                     select task_id from memory_evidence where memory_id = n.id and task_id is not null
                     union all
                     select task_id from agent_made where object_id = n.id)
                 ) x (kind, id)
               )
               select space_id from space where space_id in (
                 select t.space_id from n join task t on t.task_id = n.id where n.kind = 'run'
                 union
                 select l.evidence ->> 'from_space' from n join read_log l on l.root_task_id = n.id
                 where n.kind = 'run' and l.evidence ? 'from_space'
                 union
                 select e.space_id from n join memory_evidence e on e.memory_id = n.id
                 where n.kind = 'thing' and e.space_id is not null
                 union
                 select a.copied_from_space_id from n join artifact a on a.artifact_id = n.id
                 where n.kind = 'thing' and a.copied_from_space_id is not null
                 union
                 select v.origin from n join message m on m.message_id = n.id cross join lateral (values
                   (m.body ->> 'shared_from_space_id'), (m.body ->> 'forked_from_space_id'), (m.body ->> 'origin_space_id')) v (origin)
                 where n.kind = 'thing')
               order by space_id""",
            (list(runs), list(things)),
        ).fetchall()
    ]


def made_for_whom(conn, kind: str, ids: list[str]) -> dict[str, str]:
    """The name of the person an agent made each of these for. What people made themselves is left out."""
    return {
        r["object_id"]: r["display_name"]
        for r in conn.execute(
            """select m.object_id, p.display_name from agent_made m join principal p on p.principal_id = m.made_for
               where m.object_id = any(%s) and m.object_kind = %s""",
            (ids, kind),
        ).fetchall()
    }


def _event(conn, space_id: str, epoch: int, text: str, **extra: Any) -> None:
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
        (new_id("msg"), space_id, epoch, json.dumps({"text": text, **extra})),
    )
    hub.publish_space_event(space_id, "message", epoch=epoch, conn=conn)


def _covers(a: str, b: str) -> bool:
    """Pattern ``a`` allows everything pattern ``b`` allows."""
    return a == b or a == "*" or (a.endswith(".*") and b.startswith(a[:-1]))


def intersect_scope(child: list[str], parent: list[str]) -> list[str]:
    """A child's scope can only narrow its parent's. A child wildcard narrows to whatever the parent allows."""
    out: set[str] = set()
    for c in child:
        for p in parent:
            if _covers(p, c):
                out.add(c)
            elif _covers(c, p):
                out.add(p)
    return sorted(out)


def _task(conn, task_id: str) -> dict:
    row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown task")
    return row


TRUSTED_READ_SERVERS_CHAT = ("memory", "history", "prompt", "steer")
TRUSTED_READ_SERVERS_STRICT = ("memory", "prompt")


def task_has_untrusted_reads(
    conn,
    root_task_id: str,
    *,
    exempt_history: bool = True,
    exclude_servers: tuple[str, ...] = (),
) -> bool:
    """Single source of truth for FIDES untrusted-data taint checks on a root task's read_log.

    * ``exempt_history=True``: chat approvals, monitors, memory pinning, history replay, platform making.
      ``memory``, ``history``, ``prompt``, and ``steer`` rows are trusted UNLESS ``evidence->>'untrusted' = 'true'``.
    * ``exempt_history=False``: strict Tier-1 auto-internal workflows, event bus, and workflow state.
      Only ``memory`` and ``prompt`` rows without ``evidence->>'untrusted' = 'true'`` are trusted.
    """
    trusted = list(TRUSTED_READ_SERVERS_CHAT if exempt_history else TRUSTED_READ_SERVERS_STRICT)
    if exclude_servers:
        row = conn.execute(
            """select exists (
                 select 1 from read_log
                 where root_task_id = %s
                   and server <> all(%s)
                   and (server <> all(%s) or coalesce((evidence->>'untrusted')::boolean, false) = true)
               ) as u""",
            (root_task_id, list(exclude_servers), trusted),
        ).fetchone()
    else:
        row = conn.execute(
            """select exists (
                 select 1 from read_log
                 where root_task_id = %s
                   and (server <> all(%s) or coalesce((evidence->>'untrusted')::boolean, false) = true)
               ) as u""",
            (root_task_id, trusted),
        ).fetchone()
    return bool(row and row["u"])


def tasks_with_untrusted_reads(
    conn,
    root_task_ids: list[str],
    *,
    exempt_history: bool = False,
) -> set[str]:
    """Batch version of ``task_has_untrusted_reads`` for event-bus dispatch."""
    if not root_task_ids:
        return set()
    trusted = list(TRUSTED_READ_SERVERS_CHAT if exempt_history else TRUSTED_READ_SERVERS_STRICT)
    return {
        r["task_id"]
        for r in conn.execute(
            """select t.task_id from unnest(%s::text[]) as t (task_id)
               where exists (
                 select 1 from read_log l
                 where l.root_task_id = t.task_id
                   and (l.server <> all(%s) or coalesce((l.evidence->>'untrusted')::boolean, false) = true)
               )""",
            (root_task_ids, trusted),
        ).fetchall()
    }


def _close_children(conn, root_task_id: str) -> None:
    """A run is over: stop the subagents it left behind, and withdraw what they were still asking approval for."""
    conn.execute(
        """update task set status = 'cancelled', ended_at = now()
           where root_task_id = %s and task_id <> %s and status = 'running'""",
        (root_task_id, root_task_id),
    )
    conn.execute(
        """update approval set status = 'cancelled', decided_at = now()
           where status = 'pending' and task_id in (select task_id from task where root_task_id = %s and task_id <> %s)""",
        (root_task_id, root_task_id),
    )


def _context_label_set(conn, task: dict) -> list[int]:
    """Every label any task in this tree has read so far."""
    rows = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s order by label_id",
        (task["root_task_id"],),
    ).fetchall()
    return [r["label_id"] for r in rows]


def first_time(conn, scope: str, key: str, *, keep_seconds: int) -> bool:
    """Whether ``key`` is new within ``scope``, remembering it for ``keep_seconds``. A second caller with the same key
    gets False: a replayed webhook callback, or a chat event delivered twice. What was remembered longer ago than that
    counts as new again.

    Scopes: ``bridge:<binding_id>`` for signed callbacks of a room's channel, ``chat:<provider>`` for Teams
    events. ``notify_delivery.prune`` clears what has run out.
    """
    return bool(
        conn.execute(
            """insert into replay_guard (scope, key, expires_at) values (%s, %s, now() + make_interval(secs => %s))
               on conflict (scope, key) do update set seen_at = now(), expires_at = excluded.expires_at
                 where replay_guard.expires_at < now()
               returning 1""",
            (scope, key, keep_seconds),
        ).fetchone()
    )
