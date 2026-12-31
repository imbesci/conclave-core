from __future__ import annotations

from typing import Any


def with_current_wording(
    conn, evidence: dict[str, Any], memory: dict[str, Any], viewer: str
) -> dict[str, Any]:
    """The evidence with the memory's text as it is now, or as the viewer accepted it when it was shared with them."""
    shown = {
        "memory_id": memory["memory_id"],
        "scope": memory.get("scope") or evidence.get("scope") or "space",
        "kind": memory.get("kind") or evidence.get("kind") or "reference",
        "authority": memory.get("authority") or evidence.get("authority") or "data",
        "title": memory.get("title") or "",
        "snippet": memory.get("body") or "",
    }
    if evidence.get("scope") == "shared" and memory.get("owner_id") != viewer:
        shown |= _accepted_wording(conn, memory["memory_id"], viewer)
    return {**evidence, **shown, "snippet": shown["snippet"][:2000]}


def _accepted_wording(conn, memory_id: str, viewer: str) -> dict[str, Any]:
    share = conn.execute(
        """select accepted_title, accepted_body, accepted_authority
           from memory_share
           where memory_id = %s and recipient_id = %s
             and status in ('accepted', 'muted')
             and accepted_body is not null
           limit 1""",
        (memory_id, viewer),
    ).fetchone()
    if not share:
        return {}
    accepted = {"scope": "shared", "snippet": share["accepted_body"]}
    if share.get("accepted_title"):
        accepted["title"] = share["accepted_title"]
    if share.get("accepted_authority"):
        accepted["authority"] = share["accepted_authority"]
    return accepted
