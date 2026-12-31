from __future__ import annotations

from typing import Any


class Drifted(Exception):
    """Something the approval relied on has changed since, so the request is cancelled for this reason."""


def lock_source(conn, request: dict[str, Any], *, reason: str) -> dict[str, Any]:
    """The memory the request is about, if its text is still what was approved."""
    memory_id = request.get("source_memory_id")
    memory = (
        conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
        if memory_id
        else None
    )
    if not memory or memory["status"] != "active" or memory["body_sha256"] != request["snapshot_sha256"]:
        raise Drifted(reason)
    return memory
