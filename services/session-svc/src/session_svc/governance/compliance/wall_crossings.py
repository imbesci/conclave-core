from __future__ import annotations

import json
import logging
from typing import Any

from conclave_policy import may_stay
from conclave_service import new_id

from session_svc.automation.jobs import periodic
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import start_new_epoch

log = logging.getLogger("conclave.compliance")


def _event(conn, space_id: str, epoch: int, text: str, **extra: Any) -> None:
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
        (new_id("msg"), space_id, epoch, json.dumps({"text": text, **extra})),
    )
    hub.publish_space_event(space_id, "message", epoch=epoch, conn=conn)


def has_active_wall_crossing(conn, principal_id: str, space_id: str) -> bool:
    """True when an approved, unexpired wall-crossing covers (principal_id, space_id)."""
    row = conn.execute(
        """
        select 1 from wall_crossing
        where principal_id = %s and space_id = %s and status = 'approved' and expires_at > now()
        limit 1
        """,
        (principal_id, space_id),
    ).fetchone()
    return row is not None


def _separate(conn, a: str, b: str) -> list[dict]:
    """Take one side of a new wall out of every space both sides are in. The side of whoever made the space stays, or
    the larger one when they have left. People with an approved wall-crossing stay. Returns the division spaces that
    changed; a private room's existence is nobody else's business, so its members are told in the room."""
    spaces = conn.execute(
        """select s.* from space s
           where s.kind <> 'personal' and (
             select count(distinct side) from (
               select lower(btrim(pb.barrier)) as side
               from space_member m join principal_barrier pb using (principal_id)
               where m.space_id = s.space_id and lower(btrim(pb.barrier)) in (%s, %s)
               union
               select lower(btrim(p.barrier)) as side
               from space_member m join principal p using (principal_id)
               where m.space_id = s.space_id and p.barrier is not null and lower(btrim(p.barrier)) in (%s, %s)
             ) u
           ) = 2
           order by s.space_id for update of s""",
        (a, b, a, b),
    ).fetchall()
    changed: list[dict] = []
    for space in spaces:
        rows = conn.execute(
            """select distinct m.principal_id, side from (
                 select m.principal_id, lower(btrim(pb.barrier)) as side
                 from space_member m join principal_barrier pb using (principal_id)
                 where m.space_id = %s and lower(btrim(pb.barrier)) in (%s, %s)
                 union
                 select m.principal_id, lower(btrim(p.barrier)) as side
                 from space_member m join principal p using (principal_id)
                 where m.space_id = %s and p.barrier is not null and lower(btrim(p.barrier)) in (%s, %s)
               ) m order by m.principal_id""",
            (space["space_id"], a, b, space["space_id"], a, b),
        ).fetchall()
        sides = {side: [r["principal_id"] for r in rows if r["side"] == side] for side in (a, b)}
        stays = next((side for side, who in sides.items() if space["created_by"] in who), None)
        stays = stays or max((a, b), key=lambda side: (len(sides[side]), side))
        gone = 0
        for pid in sides[b if stays == a else a]:
            if has_active_wall_crossing(conn, pid, space["space_id"]):
                continue
            got = _remove_wall_crossed_member(
                conn,
                space["space_id"],
                pid,
                "An ethical wall now applies here · some people were removed and agents restarted",
                kind_detail="ethical_wall",
            )
            gone += bool(got["removed"])
        if gone and space["kind"] == "division":
            changed.append({"space_id": space["space_id"], "name": space["name"], "removed": gone})
    return changed


@periodic("enforce_ethical_walls", seconds=300)
def enforce_ethical_walls(conn) -> int:
    """Enforce every declared ethical wall on existing rooms, including walls that existed before an upgrade."""
    rows = conn.execute(
        "select barrier_a, barrier_b from barrier_conflict order by barrier_a, barrier_b"
    ).fetchall()
    changed = 0
    for r in rows:
        changed += len(_separate(conn, r["barrier_a"], r["barrier_b"]))
    return changed


def _remove_wall_crossed_member(
    conn, space_id: str, principal_id: str, notice: str, *, kind_detail: str = "wall_crossing_ended"
) -> dict:
    space = conn.execute("select * from space where space_id = %s for update", (space_id,)).fetchone()
    if not space:
        return {"space_id": space_id, "removed": False}
    if may_stay(conn, principal_id, space):
        return {"space_id": space_id, "removed": False}
    deleted = conn.execute(
        "delete from space_member where space_id = %s and principal_id = %s returning principal_id",
        (space_id, principal_id),
    ).fetchone()
    if deleted:
        from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member

        disable_bindings_for_removed_member(conn, space_id, principal_id)
    from session_svc.access.viewer_access.cancelling import cancel_member_work_in_space

    cancel_member_work_in_space(conn, space_id, principal_id)
    if not deleted:
        return {"space_id": space_id, "removed": False}
    if space["kind"] == "division":
        hub.publish_space_event(space_id, "epoch", epoch=int(space["current_epoch"]), conn=conn)
        return {"space_id": space_id, "removed": True, "epoch": space["current_epoch"]}
    info = start_new_epoch(conn, space, "revocation")
    _event(conn, space_id, info["epoch"], notice, kind_detail=kind_detail)
    return {"space_id": space_id, "removed": True, "epoch": info["epoch"]}


def expire_wall_crossings(
    conn, *, space_id: str | None = None, principal_id: str | None = None
) -> list[dict]:
    """Expire overdue wall-crossings in deterministic space_id order, removing access & cancelling tasks."""
    clauses = ["status = 'approved'", "expires_at <= now()"]
    params: list[Any] = []
    if space_id:
        clauses.append("space_id = %s")
        params.append(space_id)
    if principal_id:
        clauses.append("principal_id = %s")
        params.append(principal_id)
    where = " and ".join(clauses)
    if not conn.execute(f"select 1 from wall_crossing where {where} limit 1", params).fetchone():
        return []
    overdue = conn.execute(
        f"update wall_crossing set status = 'expired', revoked_at = now() where {where} "
        "returning crossing_id, principal_id, space_id",
        params,
    ).fetchall()
    out: list[dict] = []
    for row in sorted(overdue, key=lambda r: (r["space_id"], r["principal_id"])):
        if has_active_wall_crossing(conn, row["principal_id"], row["space_id"]):
            out.append(
                {
                    "crossing_id": row["crossing_id"],
                    "principal_id": row["principal_id"],
                    "space_id": row["space_id"],
                    "removed": False,
                }
            )
            continue
        effect = _remove_wall_crossed_member(
            conn,
            row["space_id"],
            row["principal_id"],
            "A wall-crossing window expired · running tasks stopped and agents restarted",
        )
        out.append({"crossing_id": row["crossing_id"], "principal_id": row["principal_id"], **effect})
    return out


@periodic("expire-wall-crossings", seconds=10)
def _expire_wall_crossings_job(conn) -> int:
    """Periodic backstop expiring overdue wall-crossings even when nobody opens the room."""
    return len(expire_wall_crossings(conn))
