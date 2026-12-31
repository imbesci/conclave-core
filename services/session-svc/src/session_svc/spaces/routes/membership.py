from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.epochs import members, settle_entitlements, start_new_epoch
from session_svc.spaces.membership.admission import _admit, check_cross_division_room_allowed
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import _event
from session_svc.spaces.schemas import MemberIn
from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member


def add_membership_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/members")
    def add_member(space_id: str, body: MemberIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            expire_wall_crossings(conn, space_id=space_id, principal_id=body.principal_id)
            space = _space(conn, space_id, for_update=True)
            if space["kind"] == "personal":
                raise HTTPException(400, "personal spaces have one member")
            if conn.execute(
                "select 1 from space_member where space_id=%s and principal_id=%s",
                (space_id, body.principal_id),
            ).fetchone():
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            settle_entitlements(conn, [body.principal_id])
            _admit(conn, space, body.principal_id)
            if space["kind"] == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(
                    conn, [*members(conn, space_id), body.principal_id], space_id=space_id
                )
                if not cross_ok:
                    raise HTTPException(
                        403,
                        {
                            "error": "admission_denied",
                            "principal_id": body.principal_id,
                            "reason": cross_reason,
                        },
                    )
            name = _principal(conn, body.principal_id)["display_name"]
            if space["kind"] == "division":
                conn.execute(
                    "insert into space_member values (%s, %s, %s)",
                    (space_id, body.principal_id, space["current_epoch"]),
                )
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            conn.execute(
                "insert into space_member values (%s, %s, %s)",
                (space_id, body.principal_id, space["current_epoch"] + 1),
            )
            info = start_new_epoch(conn, space, "member_joined")
            _event(
                conn,
                space_id,
                info["epoch"],
                f"{name} joined · agents restarted for the people now here",
                kind_detail="member_joined",
                principal_id=body.principal_id,
            )
        return {"space_id": space_id, "epoch": info["epoch"], "changed": True}

    @router.delete("/v1/spaces/{space_id}/members/{principal_id}")
    def remove_member(space_id: str, principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space = _space(conn, space_id, for_update=True)
            if space["kind"] == "personal":
                raise HTTPException(400, "cannot remove the sole owner of a personal session")
            conn.execute(
                "delete from space_member where space_id = %s and principal_id = %s", (space_id, principal_id)
            )
            disable_bindings_for_removed_member(conn, space_id, principal_id)
            from session_svc.access.viewer_access.cancelling import cancel_member_work_in_space

            cancel_member_work_in_space(conn, space_id, principal_id)
            if space["kind"] == "division":
                from session_svc.live.hub.live_hub import hub

                hub.publish_space_event(space_id, "epoch", epoch=int(space["current_epoch"]), conn=conn)
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            info = start_new_epoch(conn, space, "member_left")
            _event(
                conn,
                space_id,
                info["epoch"],
                "Someone left · agents restarted for the people now here",
                kind_detail="member_left",
            )
        return {"space_id": space_id, "epoch": info["epoch"], "changed": True}
