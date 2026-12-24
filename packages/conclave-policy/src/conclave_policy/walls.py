"""Whether two sides of an ethical wall may be in one space, read from the database."""

from __future__ import annotations

import psycopg

from .cedar import authorize_join
from .scope import groups_of, meets_admission


def barrier_conflicts(conn: psycopg.Connection) -> set[tuple[str, str]]:
    """The configured ethical-wall pairs (always with the default private <-> public)."""
    pairs: set[tuple[str, str]] = {("private", "public")}
    # Never swallow a read error here: missing pairs would let someone through a configured wall.
    for r in conn.execute("select barrier_a, barrier_b from barrier_conflict").fetchall():
        a, b = str(r["barrier_a"]).strip().lower(), str(r["barrier_b"]).strip().lower()
        if a and b and a != b:
            pairs.add((a, b) if a < b else (b, a))
    return pairs


def may_stay(conn: psycopg.Connection, principal_id: str, space: dict, *, crossed: bool = False) -> bool:
    """Whether this member could join the space as it is now. ``crossed``: they hold an approved wall-crossing for it."""
    person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not person or not person.get("active", True):
        return False
    others = [
        r["barrier"]
        for r in conn.execute(
            """select p.barrier from space_member m join principal p using (principal_id)
               where m.space_id = %s and m.principal_id <> %s""",
            (space["space_id"], principal_id),
        ).fetchall()
        if r["barrier"]
    ]
    qualifies = space["kind"] != "division" or meets_admission(groups_of(conn, principal_id), space["admission"])
    return authorize_join(
        person, space, others, qualifies, has_wall_crossing=crossed, conflict_pairs=barrier_conflicts(conn)
    ).allowed
