from __future__ import annotations


def _room_file_min_epoch(conn, space: dict) -> int:
    """In private rooms, agents may only read uploads from the epoch of the newest current member onward."""
    if space["kind"] != "private":
        return 0
    row = conn.execute(
        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
        (space["space_id"],),
    ).fetchone()
    return int(row["m"]) if row else 0
