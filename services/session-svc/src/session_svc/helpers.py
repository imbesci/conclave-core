"""Shared domain helpers for spaces, membership, scope intersection, and principal rescoping."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from conclave_policy import authorize_join, groups_of, meets_admission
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


def _rescope_principal_spaces(
    conn,
    principal_id: str,
    reason: str,
    *,
    barrier_changed: bool = False,
    stamp_entitlement_ts: bool = True,
) -> list[dict]:
    """Re-scope every space a person belongs to after an entitlement or barrier change.

    Locks spaces in deterministic ``space_id`` order to prevent deadlocks, and re-checks Cedar barriers on BOTH
    division AND private rooms when a person's barrier class changes (H1).
    """
    changed: list[dict] = []
    person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    spaces = conn.execute(
        """select s.* from space s join space_member m using (space_id)
           where m.principal_id = %s
           order by s.space_id for update of s""",
        (principal_id,),
    ).fetchall()
    for space in spaces:
        other_barriers = [
            r["barrier"]
            for r in conn.execute(
                "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s and m.principal_id <> %s",
                (space["space_id"], principal_id),
            ).fetchall()
            if r["barrier"]
        ]
        if space["kind"] == "division":
            qualifies = meets_admission(groups_of(conn, principal_id), space["admission"])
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
        if space["kind"] == "private" and barrier_changed and person:
            crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
            if not authorize_join(
                person,
                space,
                other_barriers,
                True,
                has_wall_crossing=crossed,
                conflict_pairs=barrier_conflicts(conn),
            ).allowed:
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
    return row


def _space_barriers(conn, space_id: str) -> list[str]:
    return [
        r["barrier"]
        for r in conn.execute(
            "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s",
            (space_id,),
        ).fetchall()
        if r["barrier"]
    ]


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
    """Admission: active user check + Cedar barrier rules (with active wall-crossings) + declared division admission."""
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
    qualifies = (
        meets_admission(groups_of(conn, principal_id), space["admission"])
        if space["kind"] == "division"
        else True
    )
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
                   select 'run', t.root_task_id from task t where n.kind = 'thing' and t.task_id in (
                     select task_id from message where message_id = n.id
                     union all
                     select v.task_id from artifact a join artifact v on v.series_id = a.series_id and v.version <= a.version
                     where a.artifact_id = n.id
                     union all
                     select task_id from memory where memory_id = n.id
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

    Scopes: ``bridge:<binding_id>`` for signed callbacks of a room's channel, ``chat:<provider>`` for Slack and Teams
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
