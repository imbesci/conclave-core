"""Shared domain helpers for spaces, membership, scope intersection, and principal rescoping."""

from __future__ import annotations

import logging

from conclave_policy import barrier_conflicts
from conclave_service import require_caller_roles
from fastapi import HTTPException

_AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


log = logging.getLogger("conclave.session")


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
    for b in sorted(desired_set):
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               values (%s, %s, %s)
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, b, source),
        )
    after_all = table_barriers_of(conn, pid)
    return prior_all, after_all != prior_all
