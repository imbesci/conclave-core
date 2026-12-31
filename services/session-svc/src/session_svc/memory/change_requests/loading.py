from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.memory.text_safety import assert_no_secrets
from session_svc.spaces.membership.lookups import _space


def load_memory_to_publish(conn, actor: str, memory_id: str) -> dict[str, Any]:
    """The memory, if this person may ask for it to be published or upgraded."""
    mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
    if not mem or mem["status"] != "active":
        raise HTTPException(404, "unknown or inactive memory")
    if not can_viewer_read_memory(conn, dict(mem), actor):
        raise HTTPException(404, "unknown memory")

    if mem["scope"] in ("personal", "session") and mem.get("owner_id") != actor:
        raise HTTPException(403, "only the memory owner can publish this memory")
    if mem["scope"] == "space" and mem["created_by"] != actor:
        sp = _space(conn, mem["space_id"], for_update=False)
        if not (sp["kind"] == "division" and can(conn, actor, "content.moderate", sp.get("division_id"))):
            raise HTTPException(403, "only the note author can request upgrading this room note")
    if mem["scope"] == "division" and not can(conn, actor, "memory.manage", mem.get("division_id")):
        raise HTTPException(403, "only division memory managers can republish division memories")

    assert_no_secrets(mem["title"], mem["body"], *list(mem.get("keywords") or []))
    mine = set(viewer_permitted(conn, actor))
    if mem.get("label_ids") and not label_set_readable(mem["label_ids"], mine):
        raise HTTPException(403, "actor lacks required label entitlements")
    return mem
