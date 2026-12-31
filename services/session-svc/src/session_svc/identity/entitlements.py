from __future__ import annotations

from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

from session_svc.config.identifiers import is_valid_barrier
from session_svc.spaces.membership.barriers import (
    assert_no_self_conflicting_barriers,
    seed_legacy_scalar_barrier,
    table_barriers_of,
)
from session_svc.spaces.membership.rescoping import group_add_is_revocation


def _normalize_barriers(barrier: str | None, barriers: list[str] | None) -> list[str]:
    """Validate and deduplicate single + multi-deal barrier names into canonical lowercase sorted form."""
    out: set[str] = set()
    if barrier is not None:
        if not is_valid_barrier(barrier):
            raise HTTPException(400, f"invalid barrier class {barrier!r}")
        out.add(barrier.strip().lower())
    if barriers is not None:
        for raw in barriers:
            if not isinstance(raw, str) or not raw.strip() or not is_valid_barrier(raw):
                raise HTTPException(400, f"invalid barrier class {raw!r}")
            out.add(raw.strip().lower())
    return sorted(out)


class EntitlementEvent(BaseModel):
    principal_id: str
    group_id: str | None = None
    barrier: str | None = None
    op: Literal["add", "remove", "add_barrier", "remove_barrier"]


class BatchEntitlementsIn(BaseModel):
    events: list[EntitlementEvent] = Field(default_factory=list, max_length=2000)


def _validate_entitlement_event(ev: EntitlementEvent) -> None:
    if ev.principal_id.startswith("svc:"):
        raise HTTPException(403, "service principals cannot hold IdP groups or barriers")
    if ev.op in ("add", "remove"):
        if not (ev.group_id and ev.group_id.strip()):
            raise HTTPException(400, f"group_id is required for op={ev.op!r}")
    else:
        if not (ev.barrier and ev.barrier.strip()) or not is_valid_barrier(ev.barrier):
            raise HTTPException(400, f"valid barrier is required for op={ev.op!r}")


def _apply_entitlement_event(conn, ev: EntitlementEvent) -> dict[str, bool]:
    """Apply one group or barrier mutation inside an already-locked transaction."""
    pid = ev.principal_id
    if ev.op == "add":
        gid = (ev.group_id or "").strip()
        ins = conn.execute(
            "insert into principal_group values (%s, %s) on conflict do nothing returning principal_id",
            (pid, gid),
        ).fetchone()
        if ins is not None:
            conn.execute(
                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                (pid, gid),
            )
            is_rev = group_add_is_revocation(conn, [gid])
            return {"changed": True, "revocation": is_rev, "barrier_added": False, "barrier_removed": False}
        return {"changed": False, "revocation": False, "barrier_added": False, "barrier_removed": False}
    if ev.op == "remove":
        gid = (ev.group_id or "").strip()
        deleted = conn.execute(
            "delete from principal_group where principal_id = %s and group_id = %s returning principal_id",
            (pid, gid),
        ).fetchone()
        if deleted is not None:
            conn.execute(
                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                (pid, gid),
            )
            return {"changed": True, "revocation": True, "barrier_added": False, "barrier_removed": False}
        return {"changed": False, "revocation": False, "barrier_added": False, "barrier_removed": False}
    b = (ev.barrier or "").strip().lower()
    seed_legacy_scalar_barrier(conn, pid)
    cur = table_barriers_of(conn, pid)
    if ev.op == "add_barrier":
        assert_no_self_conflicting_barriers(conn, cur | {b}, prior_barriers=cur)
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               values (%s, %s, 'acl_push')
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, b),
        )
        effective_added = b not in cur
        return {
            "changed": effective_added,
            "revocation": effective_added,
            "barrier_added": effective_added,
            "barrier_removed": False,
        }
    conn.execute(
        "delete from principal_barrier where principal_id = %s and barrier = %s and source = any(%s)",
        (pid, b, ["acl_push", "manual", "legacy"]),
    )
    after = table_barriers_of(conn, pid)
    effective_removed = b in cur and b not in after
    return {
        "changed": effective_removed,
        "revocation": False,
        "barrier_added": False,
        "barrier_removed": effective_removed,
    }
