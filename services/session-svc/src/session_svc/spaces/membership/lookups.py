from __future__ import annotations

import hashlib

from conclave_policy import barriers_of, space_member_barriers
from fastapi import HTTPException

from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import start_new_epoch


def evict_entra_group_cache(
    conn,
    *,
    principal_id: str | None = None,
    external_oid: str | None = None,
) -> None:
    """Clear L2 shared Entra group cache and broadcast immediate L1 eviction to all edge replicas."""
    ext_oid = (external_oid or "").strip() or None
    pid = (principal_id or "").strip() or None
    if pid and not ext_oid:
        row = conn.execute("select external_oid from principal where principal_id = %s", (pid,)).fetchone()
        if row and row.get("external_oid"):
            ext_oid = str(row["external_oid"]).strip() or None
    if ext_oid and pid:
        conn.execute(
            "delete from entra_group_cache where external_oid = %s or principal_id = %s",
            (ext_oid, pid),
        )
    elif ext_oid:
        conn.execute("delete from entra_group_cache where external_oid = %s", (ext_oid,))
    elif pid:
        conn.execute("delete from entra_group_cache where principal_id = %s", (pid,))
    if ext_oid or pid:
        hub.publish_auth_evict(conn, external_oid=ext_oid, principal_id=pid)


def _advisory_lock_key(tag: str) -> int:
    return int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:8], "big", signed=True)


def _ensure_personal_space(conn, principal_id: str) -> str:
    space_id = f"personal_{principal_id}"
    existing = conn.execute("select space_id, kind from space where space_id = %s", (space_id,)).fetchone()
    if existing:
        if existing["kind"] != "personal":
            raise HTTPException(409, f"reserved personal space id {space_id!r} corrupted")
        return space_id
    conn.execute(
        "insert into space (space_id, kind, name, created_by) values (%s, 'personal', 'My workspace', %s)",
        (space_id, principal_id),
    )
    conn.execute("insert into space_member values (%s, %s, 1)", (space_id, principal_id))
    space = _space(conn, space_id, for_update=True)
    start_new_epoch(conn, space, None)
    return space_id


def _space(conn, space_id: str, *, for_update: bool = False) -> dict:
    if for_update:
        row = conn.execute(
            "select * from space where space_id = %s for no key update", (space_id,)
        ).fetchone()
    else:
        row = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown space")
    return row


def _principal(conn, principal_id: str) -> dict:
    row = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not row:
        raise HTTPException(404, f"unknown principal {principal_id}")
    return {**dict(row), "barriers": barriers_of(conn, principal_id)}


def _space_barriers(conn, space_id: str) -> list[str]:
    return space_member_barriers(conn, space_id)
