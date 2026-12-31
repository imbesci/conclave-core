from __future__ import annotations

from conclave_service import new_id

from session_svc.spaces.epochs import start_new_epoch
from session_svc.spaces.membership.admission import _admit
from session_svc.spaces.membership.lookups import _space


def open_personal_session(
    conn,
    owner: str,
    name: str,
    *,
    space_id: str | None = None,
    customized: bool = True,
    title_source: str = "user",
) -> dict:
    """A new session that only ``owner`` is in."""
    space_id = space_id or new_id("ps")
    conn.execute(
        """insert into space (space_id, kind, name, created_by, title_customized, title_source)
           values (%s, 'personal', %s, %s, %s, %s)""",
        (space_id, name, owner, customized, title_source),
    )
    space = _space(conn, space_id, for_update=True)
    _admit(conn, space, owner)
    conn.execute("insert into space_member values (%s, %s, 1)", (space_id, owner))
    info = start_new_epoch(conn, space, None)
    return {"space_id": space_id, "epoch": info["epoch"], "kind": "personal", "name": name}
