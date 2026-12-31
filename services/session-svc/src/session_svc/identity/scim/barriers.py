from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.config.identifiers import is_valid_barrier
from session_svc.spaces.membership.barriers import (
    _DESK_BARRIERS,
    assert_no_self_conflicting_barriers,
    conflicting_barriers_for,
    seed_legacy_scalar_barrier,
    sync_principal_barriers,
    table_barriers_of,
)


def _normalize_scim_barriers(barrier_val: Any = None, barriers_val: Any = None) -> list[str]:
    out: set[str] = set()
    if barrier_val is not None:
        if not isinstance(barrier_val, str) or not is_valid_barrier(barrier_val):
            raise HTTPException(400, f"invalid barrier class {barrier_val!r}")
        if barrier_val.strip():
            out.add(barrier_val.strip().lower())
    if barriers_val is not None:
        if not isinstance(barriers_val, list):
            raise HTTPException(400, "barriers must be a list of strings")
        for raw in barriers_val:
            if not isinstance(raw, str) or not raw.strip() or not is_valid_barrier(raw):
                raise HTTPException(400, f"invalid barrier class {raw!r}")
            out.add(raw.strip().lower())
    return sorted(out)


def _sync_scim_barriers(conn, pid: str, desired: list[str], *, op: str = "replace") -> bool:
    """Apply SCIM add/remove/replace barrier mutations while preserving acl_push & entra deal walls (B1, M1, L4)."""
    from session_svc.spaces.membership.acting_for import act_as

    act_as(conn, "scim")
    seed_legacy_scalar_barrier(conn, pid)
    prior = table_barriers_of(conn, pid)
    norm_op = (op or "replace").strip().lower()
    desired_set = {b.strip().lower() for b in desired if b and b.strip()}
    if norm_op == "add":
        desk_adds = desired_set & _DESK_BARRIERS
        displaced_desks: set[str] = set()
        if desk_adds:
            conflicts = conflicting_barriers_for(conn, desk_adds) & _DESK_BARRIERS
            if conflicts:
                rows = conn.execute(
                    "select lower(btrim(barrier)) as b, source from principal_barrier where principal_id = %s",
                    (pid,),
                ).fetchall()
                for r in rows:
                    if str(r["b"]) in conflicts and str(r["source"]) in ("entra", "scim", "manual", "legacy"):
                        displaced_desks.add(str(r["b"]))
        effective_prior = table_barriers_of(
            conn, pid, exclude_sources=("entra", "scim", "manual", "legacy")
        ) | {b for b in prior if b not in displaced_desks}
        assert_no_self_conflicting_barriers(conn, effective_prior | desired_set, prior_barriers=prior)
        if displaced_desks:
            conn.execute(
                """delete from principal_barrier
                   where principal_id = %s and barrier = any(%s) and source = any(%s)""",
                (pid, sorted(displaced_desks), ["entra", "scim", "manual", "legacy"]),
            )
        for b in sorted(desired_set):
            conn.execute(
                """insert into principal_barrier (principal_id, barrier, source)
                   values (%s, %s, 'scim')
                   on conflict (principal_id, barrier, source) do nothing""",
                (pid, b),
            )
        return table_barriers_of(conn, pid) != prior
    if norm_op == "remove":
        if desired_set:
            desk_rems = sorted(desired_set & _DESK_BARRIERS)
            other_rems = sorted(desired_set - _DESK_BARRIERS)
            if desk_rems:
                conn.execute(
                    """delete from principal_barrier
                       where principal_id = %s and barrier = any(%s) and source = any(%s)""",
                    (pid, desk_rems, ["scim", "entra", "manual", "legacy"]),
                )
            if other_rems:
                conn.execute(
                    """delete from principal_barrier
                       where principal_id = %s and barrier = any(%s) and source = any(%s)""",
                    (pid, other_rems, ["scim", "manual", "legacy"]),
                )
        else:
            conn.execute(
                "delete from principal_barrier where principal_id = %s and source = any(%s)",
                (pid, ["scim", "legacy"]),
            )
        return table_barriers_of(conn, pid) != prior
    _prior, changed = sync_principal_barriers(
        conn,
        pid,
        sorted(desired_set),
        source="scim",
        replace_sources=("scim", "legacy"),
        displace_sources=("entra",),
    )
    return changed
