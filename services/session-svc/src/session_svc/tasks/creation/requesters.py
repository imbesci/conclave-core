from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.automation.scheduler.principals import service_principal_id
from session_svc.spaces.epochs import members


def check_requester(conn, space: dict[str, Any], requester: dict[str, Any], *, service_allowed: bool) -> None:
    """People must be in the room; a division's service account may only read, and only when a schedule starts it."""
    requested_by = requester["principal_id"]
    if not requester.get("is_service"):
        if requested_by not in members(conn, space["space_id"]):
            raise HTTPException(403, "requester is not in this space")
        return
    if not service_allowed:
        raise HTTPException(403, "service principals may only be triggered via scheduled playbooks")
    holds_role = conn.execute(
        "select 1 from principal_role where principal_id = %s limit 1", (requested_by,)
    ).fetchone()
    if requester.get("can_act") or holds_role:
        raise HTTPException(403, "service principal violates read-only invariants")
    has_groups = conn.execute(
        "select 1 from principal_group where principal_id = %s limit 1", (requested_by,)
    ).fetchone()
    if has_groups:
        raise HTTPException(403, "service principal cannot hold IdP groups")
    if space["kind"] != "division" or requested_by != service_principal_id(space["space_id"]):
        raise HTTPException(403, "service principal does not match target division space")
