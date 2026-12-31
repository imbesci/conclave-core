from __future__ import annotations

from conclave_db import Database
from conclave_policy import canonical_barrier_pair
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can_any, require_permission
from session_svc.governance.compliance.schemas import BarrierConflictIn
from session_svc.governance.compliance.wall_crossings import _separate


def add_barriers_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/barriers/conflicts")
    def list_barrier_conflicts(viewer: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            if viewer:
                from session_svc.access.viewer_access.rooms import require_active_principal

                require_active_principal(conn, viewer)
                if not can_any(conn, viewer, "barriers.manage", "divisions.manage"):
                    raise HTTPException(403, "you can't see information barriers")
            return conn.execute(
                "select barrier_a, barrier_b, description, created_by, created_at from barrier_conflict order by barrier_a, barrier_b"
            ).fetchall()

    @router.post("/v1/barriers/conflicts")
    def upsert_barrier_conflict(body: BarrierConflictIn, _=EdgeOrCoreCaller) -> dict:
        from session_svc.config.identifiers import is_valid_barrier

        if not is_valid_barrier(body.barrier_a) or not is_valid_barrier(body.barrier_b):
            raise HTTPException(400, "invalid barrier compartment identifier")
        a, b = canonical_barrier_pair(body.barrier_a, body.barrier_b)
        if a == b:
            raise HTTPException(400, "a barrier compartment cannot conflict with itself")
        with db.tx() as conn:
            require_permission(conn, body.actor, "barriers.manage")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """
                insert into barrier_conflict (barrier_a, barrier_b, description, created_by)
                values (%s, %s, %s, %s)
                on conflict (barrier_a, barrier_b) do update
                  set description = excluded.description
                returning barrier_a, barrier_b, description, created_by, created_at
                """,
                (a, b, body.description.strip(), body.actor),
            ).fetchone()
            changed = _separate(conn, a, b)
            holders = [
                r["principal_id"]
                for r in conn.execute(
                    """select principal_id from principal_barrier
                       where lower(btrim(barrier)) in (%s, %s)
                       group by principal_id
                       having count(distinct lower(btrim(barrier))) >= 2
                       order by principal_id""",
                    (a, b),
                ).fetchall()
            ]
        return {**row, "spaces_changed": changed, "conflicting_principals": holders}

    @router.delete("/v1/barriers/conflicts")
    def delete_barrier_conflict(actor: str, barrier_a: str, barrier_b: str, _=EdgeOrCoreCaller) -> dict:
        a, b = canonical_barrier_pair(barrier_a, barrier_b)
        if (a, b) == ("private", "public"):
            raise HTTPException(403, "cannot remove the default private/public ethical wall")
        with db.tx() as conn:
            require_permission(conn, actor, "barriers.manage")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            deleted = conn.execute(
                "delete from barrier_conflict where barrier_a = %s and barrier_b = %s returning barrier_a",
                (a, b),
            ).fetchone()
            if not deleted:
                raise HTTPException(404, "unknown barrier conflict")
        return {"deleted": True, "barrier_a": a, "barrier_b": b}
