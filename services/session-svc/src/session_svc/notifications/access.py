from __future__ import annotations

from fastapi import HTTPException


def _me(conn, principal_id: str) -> dict:
    from session_svc.access.viewer_access.rooms import require_active_principal
    from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

    person = require_active_principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    expire_wall_crossings(conn, principal_id=principal_id)
    return person
