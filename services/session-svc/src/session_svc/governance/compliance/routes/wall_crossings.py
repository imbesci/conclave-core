from __future__ import annotations

from datetime import UTC, datetime, timedelta

from conclave_db import Database
from conclave_policy import authorize_join, groups_of, meets_admission
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, require_permission
from session_svc.governance.compliance.schemas import RevokeIn, WallCrossingDecision, WallCrossingIn
from session_svc.governance.compliance.wall_crossings import (
    _event,
    _remove_wall_crossed_member,
    expire_wall_crossings,
)
from session_svc.spaces.epochs import start_new_epoch


def _request_wall_crossing(body: WallCrossingIn, db: Database) -> dict:
    with db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
        if not space or space["kind"] == "personal":
            raise HTTPException(404, "unknown space")
        for pid in (body.principal_id, body.requested_by):
            p_row = conn.execute(
                "select principal_id, is_service, active from principal where principal_id = %s", (pid,)
            ).fetchone()
            if not p_row:
                raise HTTPException(404, f"unknown principal {pid}")
            if p_row.get("is_service") or pid.startswith("svc:"):
                raise HTTPException(403, "service principals cannot participate in wall-crossings")
            if not p_row.get("active", True):
                raise HTTPException(403, f"principal {pid} is inactive")
        cid = new_id("wc")
        row = conn.execute(
            """
                insert into wall_crossing (crossing_id, principal_id, space_id, requested_by, purpose, duration_hours)
                values (%s, %s, %s, %s, %s, %s)
                returning *
                """,
            (cid, body.principal_id, body.space_id, body.requested_by, body.purpose, body.duration_hours),
        ).fetchone()
    return row


def _list_wall_crossings(viewer: str, status: str | None, db: Database) -> list[dict]:
    with db.tx() as conn:
        from session_svc.access.viewer_access.rooms import require_active_principal

        expire_wall_crossings(conn)
        require_active_principal(conn, viewer)
        if can(conn, viewer, "barriers.manage"):
            rows = conn.execute(
                """
                    select wc.*,
                           case
                             when s.kind = 'private' and not exists (
                               select 1 from space_member sm where sm.space_id = s.space_id and sm.principal_id = %s
                             ) then 'Private room'
                             else s.name
                           end as space_name,
                           p.display_name as principal_name,
                           r.display_name as requester_name
                    from wall_crossing wc
                    join space s using (space_id)
                    join principal p on p.principal_id = wc.principal_id
                    join principal r on r.principal_id = wc.requested_by
                    where (%s::text is null or wc.status = %s)
                    order by wc.created_at desc limit 100
                    """,
                (viewer, status, status),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                    select wc.*,
                           case
                             when s.kind = 'private' and not exists (
                               select 1 from space_member sm where sm.space_id = s.space_id and sm.principal_id = %s
                             ) then 'Private room'
                             else s.name
                           end as space_name,
                           p.display_name as principal_name,
                           r.display_name as requester_name
                    from wall_crossing wc
                    join space s using (space_id)
                    join principal p on p.principal_id = wc.principal_id
                    join principal r on r.principal_id = wc.requested_by
                    where (wc.principal_id = %s or wc.requested_by = %s)
                      and (%s::text is null or wc.status = %s)
                    order by wc.created_at desc limit 100
                    """,
                (viewer, viewer, viewer, status, status),
            ).fetchall()
    return rows


def _decide_wall_crossing(crossing_id: str, body: WallCrossingDecision, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.approver, "barriers.manage")
        wc = conn.execute(
            "select * from wall_crossing where crossing_id = %s for update", (crossing_id,)
        ).fetchone()
        if not wc:
            raise HTTPException(404, "unknown wall-crossing")
        if body.approver in (wc["requested_by"], wc["principal_id"]):
            raise HTTPException(
                403, "separation of duties: compliance approver cannot be the requester or subject"
            )
        if wc["status"] != "pending":
            return wc
        if not body.allow:
            return conn.execute(
                """update wall_crossing set status = 'declined', approver = %s, decided_at = now()
                       where crossing_id = %s returning *""",
                (body.approver, crossing_id),
            ).fetchone()
        hours = body.duration_hours or wc["duration_hours"]
        expires_at = datetime.now(UTC) + timedelta(hours=hours)
        updated = conn.execute(
            """update wall_crossing
                   set status = 'approved', approver = %s, duration_hours = %s, expires_at = %s, decided_at = now()
                   where crossing_id = %s returning *""",
            (body.approver, hours, expires_at, crossing_id),
        ).fetchone()
        if body.auto_join:
            space = conn.execute(
                "select * from space where space_id = %s for update", (wc["space_id"],)
            ).fetchone()
            already = conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (wc["space_id"], wc["principal_id"]),
            ).fetchone()
            if space and not already:
                from conclave_policy import barriers_of, space_member_barriers

                from session_svc.spaces.epochs import settle_entitlements

                settle_entitlements(conn, [wc["principal_id"]])
                person = conn.execute(
                    "select * from principal where principal_id = %s", (wc["principal_id"],)
                ).fetchone()
                if not person or person.get("is_service") or not person.get("active", True):
                    return updated
                person_b = {**dict(person), "barriers": barriers_of(conn, wc["principal_id"])}
                barriers = space_member_barriers(conn, space["space_id"])
                admission = space.get("admission") or []
                if space["kind"] == "division":
                    qualifies = meets_admission(groups_of(conn, wc["principal_id"]), admission)
                else:
                    qualifies = (not admission) or meets_admission(
                        groups_of(conn, wc["principal_id"]), admission
                    )
                from conclave_policy import barrier_conflicts

                if authorize_join(
                    person_b,
                    space,
                    barriers,
                    qualifies,
                    has_wall_crossing=True,
                    conflict_pairs=barrier_conflicts(conn),
                ).allowed:
                    if space["kind"] == "division":
                        conn.execute(
                            "insert into space_member values (%s, %s, %s)",
                            (space["space_id"], wc["principal_id"], space["current_epoch"]),
                        )
                    else:
                        conn.execute(
                            "insert into space_member values (%s, %s, %s)",
                            (space["space_id"], wc["principal_id"], space["current_epoch"] + 1),
                        )
                        info = start_new_epoch(conn, space, "member_joined")
                        _event(
                            conn,
                            space["space_id"],
                            info["epoch"],
                            f"{person['display_name']} joined under an approved wall-crossing · agents restarted",
                            kind_detail="wall_crossing_joined",
                            crossing_id=crossing_id,
                        )
    return updated


def _revoke_wall_crossing(crossing_id: str, body: RevokeIn, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.revoked_by, "barriers.manage")
        wc = conn.execute(
            "select * from wall_crossing where crossing_id = %s for update", (crossing_id,)
        ).fetchone()
        if not wc:
            raise HTTPException(404, "unknown wall-crossing")
        if wc["status"] != "approved":
            raise HTTPException(409, f"cannot revoke wall-crossing in status {wc['status']!r}")
        updated = conn.execute(
            """update wall_crossing set status = 'revoked', revoked_at = now()
                   where crossing_id = %s returning *""",
            (crossing_id,),
        ).fetchone()
        effect = _remove_wall_crossed_member(
            conn,
            wc["space_id"],
            wc["principal_id"],
            "Compliance revoked a wall-crossing · running tasks stopped and agents restarted",
        )
    return {**updated, "effect": effect}


def add_wall_crossings_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/wall-crossings")
    def request_wall_crossing(body: WallCrossingIn, _=EdgeOrCoreCaller) -> dict:
        return _request_wall_crossing(body, db)

    @router.get("/v1/wall-crossings")
    def list_wall_crossings(viewer: str, status: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_wall_crossings(viewer, status, db)

    @router.post("/v1/wall-crossings/{crossing_id}/decide")
    def decide_wall_crossing(crossing_id: str, body: WallCrossingDecision, _=EdgeOrCoreCaller) -> dict:
        return _decide_wall_crossing(crossing_id, body, db)

    @router.post("/v1/wall-crossings/{crossing_id}/revoke")
    def revoke_wall_crossing(crossing_id: str, body: RevokeIn, _=EdgeOrCoreCaller) -> dict:
        return _revoke_wall_crossing(crossing_id, body, db)

    @router.post("/v1/wall-crossings/expire")
    def run_wall_crossing_expiry(_=ServiceCaller) -> dict:
        with db.tx() as conn:
            expired = expire_wall_crossings(conn)
        return {"expired": expired}
