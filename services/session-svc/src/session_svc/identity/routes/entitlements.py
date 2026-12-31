from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.identity.entitlements import (
    BatchEntitlementsIn,
    EntitlementEvent,
    _apply_entitlement_event,
    _validate_entitlement_event,
)
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.rescoping import _rescope_principal_spaces, rescope_principals_batch


def add_entitlements_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/entitlements/events")
    def entitlement_event(body: EntitlementEvent, _=EdgeOrCoreCaller) -> dict:
        """Apply a group or barrier change and re-scope every space the person is in. Revocations cancel pinned work."""
        _validate_entitlement_event(body)
        with db.tx() as conn:
            act_as(conn, "acl_push")
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            p = conn.execute(
                "select is_service from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if not p:
                raise HTTPException(404, f"unknown principal {body.principal_id!r}")
            if p.get("is_service"):
                raise HTTPException(403, "service principals cannot hold IdP groups or barriers")
            res = _apply_entitlement_event(conn, body)
            barrier_changed = res["barrier_added"] or res["barrier_removed"]
            if res["changed"]:
                reason = "revocation" if res["revocation"] else "entitlement_added"
                changed = _rescope_principal_spaces(
                    conn, body.principal_id, reason, barrier_changed=barrier_changed
                )
            else:
                changed = []
        return {"changed": changed}

    @router.post("/v1/entitlements/batch")
    def batch_entitlement_events(body: BatchEntitlementsIn, _=EdgeOrCoreCaller) -> dict:
        """Atomically apply a batch of group and barrier ACL pushes across multiple principals and rescope once per space."""
        if not body.events:
            return {"applied": 0, "changed": []}
        for ev in body.events:
            _validate_entitlement_event(ev)
        pids = sorted({ev.principal_id for ev in body.events})
        gids = sorted(
            {ev.group_id.strip() for ev in body.events if ev.op in ("add", "remove") and ev.group_id}
        )
        with db.tx() as conn:
            act_as(conn, "acl_push")
            conn.execute(
                """select s.space_id from space s
                   where exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = any(%s))
                   order by s.space_id for update""",
                (pids,),
            ).fetchall()
            p_rows = conn.execute(
                "select principal_id, is_service from principal where principal_id = any(%s) order by principal_id for no key update",
                (pids,),
            ).fetchall()
            by_pid = {r["principal_id"]: r for r in p_rows}
            missing_p = [pid for pid in pids if pid not in by_pid]
            if missing_p:
                raise HTTPException(404, f"unknown principals: {', '.join(missing_p)}")
            for pid in pids:
                if by_pid[pid].get("is_service"):
                    raise HTTPException(403, f"service principal {pid!r} cannot hold IdP groups or barriers")
            if gids:
                known_g = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (gids,)
                    ).fetchall()
                }
                missing_g = [g for g in gids if g not in known_g]
                if missing_g:
                    raise HTTPException(400, f"unknown groups: {', '.join(missing_g)}")

            flags: dict[str, dict[str, bool]] = {
                pid: {
                    "changed": False,
                    "revocation": False,
                    "added": False,
                    "barrier_added": False,
                    "barrier_removed": False,
                }
                for pid in pids
            }
            applied_count = 0
            for ev in body.events:
                res = _apply_entitlement_event(conn, ev)
                if not res["changed"]:
                    continue
                applied_count += 1
                f = flags[ev.principal_id]
                f["changed"] = True
                if res["revocation"]:
                    f["revocation"] = True
                elif ev.op == "add":
                    f["added"] = True
                if res["barrier_added"]:
                    f["barrier_added"] = True
                    f["revocation"] = True
                if res["barrier_removed"]:
                    f["barrier_removed"] = True

            all_changed = rescope_principals_batch(conn, flags)
        return {"applied": applied_count, "changed": all_changed}
