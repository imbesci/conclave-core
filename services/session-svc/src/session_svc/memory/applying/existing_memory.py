from __future__ import annotations

from typing import Any

from session_svc.memory.applying.drift import Drifted, lock_source
from session_svc.memory.room_events import announce_memory_change
from session_svc.memory.versions import _record_version
from session_svc.spaces.membership.lookups import _space


def remove_memory(conn, request: dict[str, Any], actor: str) -> str:
    memory = lock_source(conn, request, reason="source memory changed or removed before removal approval")
    memory_id = memory["memory_id"]
    conn.execute(
        "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
        (actor, memory_id),
    )
    conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
    if memory["scope"] == "space":
        _announce(conn, memory)
    return memory_id


def upgrade_to_directive(conn, request: dict[str, Any], actor: str) -> str:
    changed = "source memory changed, relabelled, or untrusted before approval"
    memory = lock_source(conn, request, reason=changed)
    if memory.get("untrusted") or request.get("snapshot_untrusted"):
        raise Drifted(changed)
    if set(memory.get("label_ids") or []) != set(request.get("snapshot_label_ids") or []):
        raise Drifted(changed)
    space = _space(conn, memory["space_id"], for_update=False) if memory.get("space_id") else None
    if not space or space.get("closed_by"):
        raise Drifted("room unavailable or closed before approval")
    updated = conn.execute(
        """update memory
           set authority = 'directive', version = version + 1, updated_at = now(), updated_by = %s
           where memory_id = %s returning *""",
        (actor, memory["memory_id"]),
    ).fetchone()
    note = f"Approved room directive ({request['request_id']})"
    _record_version(conn, dict(updated), edited_by=actor, change_note=note)
    _announce(conn, memory)
    return memory["memory_id"]


def _announce(conn, memory: dict[str, Any]) -> None:
    if memory.get("space_id"):
        announce_memory_change(
            conn, memory["space_id"], int(memory.get("epoch") or 1), memory.get("label_ids") or []
        )
