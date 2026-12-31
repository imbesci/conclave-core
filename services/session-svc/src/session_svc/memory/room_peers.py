from __future__ import annotations


def count_room_peers(conn, space_id: str, person: str) -> int:
    """How many other active people are in the room."""
    return conn.execute(
        """select count(*)::int as n from space_member sm
           join principal p on p.principal_id = sm.principal_id
           where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
        (space_id, person),
    ).fetchone()["n"]
