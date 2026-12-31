"""Whether two sides of an ethical wall may be in one space, plus shared revocation & tool policy checks."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable
from typing import Any

import psycopg
from conclave_contracts import tool_matches

from conclave_policy.cedar import authorize_join
from conclave_policy.scope import compute_scope, groups_of, meets_admission

_WORKFLOW_INTERNAL_SERVERS = frozenset({"workflow_state", "digest", "events"})


def barrier_conflicts(conn: psycopg.Connection) -> set[tuple[str, str]]:
    """The configured ethical-wall pairs (always with the default private <-> public)."""
    pairs: set[tuple[str, str]] = {("private", "public")}
    for r in conn.execute("select barrier_a, barrier_b from barrier_conflict").fetchall():
        a, b = str(r["barrier_a"]).strip().lower(), str(r["barrier_b"]).strip().lower()
        if a and b and a != b:
            pairs.add((a, b) if a < b else (b, a))
    return pairs


def barriers_of(conn: psycopg.Connection, principal_id: str) -> list[str]:
    """All ethical-wall barrier classes held by ``principal_id`` (principal_barrier union principal.barrier)."""
    rows = conn.execute(
        """
        select lower(btrim(barrier)) as b from principal_barrier where principal_id = %s and btrim(barrier) <> ''
        union
        select lower(btrim(barrier)) as b from principal
        where principal_id = %s and barrier is not null and btrim(barrier) <> ''
        """,
        (principal_id, principal_id),
    ).fetchall()
    return sorted({str(r["b"]) for r in rows if r["b"]})


def space_member_barriers(
    conn: psycopg.Connection, space_id: str, *, exclude: str | None = None
) -> list[str]:
    """Distinct barrier classes held by members of ``space_id`` (optionally excluding one principal)."""
    rows = conn.execute(
        """
        select distinct b from (
          select lower(btrim(pb.barrier)) as b
          from space_member m join principal_barrier pb using (principal_id)
          where m.space_id = %s and (%s::text is null or m.principal_id <> %s) and btrim(pb.barrier) <> ''
          union
          select lower(btrim(p.barrier)) as b
          from space_member m join principal p using (principal_id)
          where m.space_id = %s and (%s::text is null or m.principal_id <> %s)
            and p.barrier is not null and btrim(p.barrier) <> ''
        ) x
        order by b
        """,
        (space_id, exclude, exclude, space_id, exclude, exclude),
    ).fetchall()
    return [str(r["b"]) for r in rows if r["b"]]


def may_stay(conn: psycopg.Connection, principal_id: str, space: dict, *, crossed: bool = False) -> bool:
    """Whether this member could join the space as it is now. ``crossed``: they hold an approved wall-crossing for it."""
    person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not person or not person.get("active", True):
        return False
    person_with_barriers = {**dict(person), "barriers": barriers_of(conn, principal_id)}
    others = space_member_barriers(conn, space["space_id"], exclude=principal_id)
    admission = space.get("admission") or []
    if space.get("kind") == "division":
        qualifies = meets_admission(groups_of(conn, principal_id), admission)
    else:
        qualifies = (not admission) or meets_admission(groups_of(conn, principal_id), admission)
    return authorize_join(
        person_with_barriers,
        space,
        others,
        qualifies,
        has_wall_crossing=crossed,
        conflict_pairs=barrier_conflicts(conn),
    ).allowed


def _settle_expired_crossings(
    conn: psycopg.Connection, space_id: str, origin: str, notice: str, expired_wcs
) -> bool:
    space = conn.execute("select * from space where space_id = %s for update", (space_id,)).fetchone()
    removed_any = False
    for wc in expired_wcs:
        still_active = conn.execute(
            """select 1 from wall_crossing
               where principal_id = %s and space_id = %s and status = 'approved' and expires_at > now()
               limit 1""",
            (wc["principal_id"], space_id),
        ).fetchone()
        if still_active or (space and may_stay(conn, wc["principal_id"], space)):
            continue
        del_row = conn.execute(
            "delete from space_member where space_id = %s and principal_id = %s returning principal_id",
            (space_id, wc["principal_id"]),
        ).fetchone()
        conn.execute(
            "update task set status = 'cancelled', ended_at = now() where space_id = %s and requested_by = %s and status = 'running'",
            (space_id, wc["principal_id"]),
        )
        if del_row:
            removed_any = True
            conn.execute(
                "update channel_binding set enabled = false, updated_at = now() where space_id = %s and created_by = %s and deleted_at is null",
                (space_id, wc["principal_id"]),
            )
    if removed_any and space and space["kind"] == "private":
        cur_ep = space["current_epoch"]
        conn.execute(
            "update epoch set ended_at = now(), end_reason = 'revocation' where space_id = %s and epoch = %s and ended_at is null",
            (space_id, cur_ep),
        )
        conn.execute(
            """update epoch set end_reason = 'revocation' where space_id = %s and epoch in (
                 select epoch from task where space_id = %s and status = 'running') and ended_at is not null""",
            (space_id, space_id),
        )
        conn.execute(
            "update task set status = 'cancelled', ended_at = now() where space_id = %s and status = 'running'",
            (space_id,),
        )
        mems = [
            r["principal_id"]
            for r in conn.execute(
                "select principal_id from space_member where space_id = %s order by principal_id",
                (space_id,),
            ).fetchall()
        ]
        scope = compute_scope(conn, space, mems)
        nxt = cur_ep + 1
        conn.execute(
            """insert into epoch (space_id, epoch, participants, audience, permitted_label_ids, plabels_hash)
               values (%s, %s, %s, %s, %s, %s)""",
            (
                space_id,
                nxt,
                scope.participants,
                json.dumps(scope.audience),
                scope.permitted_label_ids,
                scope.plabels_hash,
            ),
        )
        conn.execute("update space set current_epoch = %s where space_id = %s", (nxt, space_id))
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body)
               values (%s, %s, %s, 'system', 'event', %s)""",
            (
                f"msg_{uuid.uuid4().hex[:20]}",
                space_id,
                nxt,
                json.dumps({"text": notice, "kind_detail": "wall_crossing_ended"}),
            ),
        )
        conn.execute(
            "select pg_notify('conclave_live', %s)",
            (
                json.dumps(
                    {
                        "type": "space_event",
                        "kind": "epoch_rotated",
                        "space_id": space_id,
                        "epoch": nxt,
                        "origin": origin,
                    },
                    separators=(",", ":"),
                ),
            ),
        )
    return True


def expire_space_wall_crossings(
    conn: psycopg.Connection,
    space_id: str,
    *,
    origin: str = "broker-svc",
    notice: str = "A wall-crossing window expired · running tasks stopped and agents restarted",
) -> bool:
    """Expire overdue wall-crossings for ``space_id``, evict ineligible members, and rotate private epoch."""
    if not conn.execute(
        """select 1 from wall_crossing
           where space_id = %s and status = 'approved' and expires_at <= now()
           limit 1""",
        (space_id,),
    ).fetchone():
        return False
    expired_wcs = conn.execute(
        """update wall_crossing set status = 'expired', revoked_at = now()
           where space_id = %s and status = 'approved' and expires_at <= now()
           returning crossing_id, principal_id""",
        (space_id,),
    ).fetchall()
    if not expired_wcs:
        return False
    return _settle_expired_crossings(conn, space_id, origin, notice, expired_wcs)


def check_platform_connector_policy(
    conn: psycopg.Connection,
    *,
    space_id: str,
    division_id: str | None,
    server: str,
    tool: str,
    eff_tools: Iterable[str],
    is_write_connector: bool,
    pc: dict[str, Any] | None = None,
    cc: dict[str, Any] | None = None,
    check_platform: bool = True,
    check_connector_and_division: bool = True,
    check_division: bool = True,
) -> str | None:
    """Shared live kill-switch, connector rollout scope, and division tool ceiling check (used by broker & session)."""
    tools = list(eff_tools)
    if check_platform and pc:
        if pc.get("actions_frozen") and is_write_connector:
            return "outbound actions are frozen by platform policy"
        if server in (pc.get("disabled_servers") or []):
            return f"server {server} is disabled by platform policy"
        if any(tool_matches(p, t_name) for p in (pc.get("disabled_tools") or []) for t_name in tools):
            return f"{tool} is disabled by platform policy"
    if check_connector_and_division:
        if cc:
            if not cc["enabled"]:
                return f"connector {server} is disabled"
            if cc["rollout_scope"] == "divisions" and division_id not in (cc["allowed_divisions"] or []):
                return f"connector {server} is not enabled for this division"
            if cc["rollout_scope"] == "spaces" and space_id not in (cc["allowed_spaces"] or []):
                return f"connector {server} is not enabled for this space"
        if check_division and division_id and server not in _WORKFLOW_INTERNAL_SERVERS:
            div = conn.execute(
                "select enabled_tools from division where division_id = %s", (division_id,)
            ).fetchone()
            if (
                div
                and div["enabled_tools"]
                and not all(any(tool_matches(p, t_name) for p in div["enabled_tools"]) for t_name in tools)
            ):
                return f"{tool} is disabled for division {division_id}"
    return None
