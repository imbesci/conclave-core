"""The things search can find. Each source looks in its own tables and returns hits the viewer may open.

Access is applied twice. ``search_entry`` rows are narrowed in SQL to the viewer's rooms, to what was said since they
joined a private room, and to labels they hold. Then every candidate is read again from its source row, joined to the
membership table, before it becomes a hit; the index alone never puts anything in front of anyone.

To add a source, call ``register`` when your module loads. For rows that belong to a room it is a few lines::

    register(room_records("grid", "Data rooms", "/grids/{id}", '''
        select grid_id as id, space_id, epoch, label_ids, title, description as text, created_by as author, created_at
        from grid'''))
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

AGENT = "agent"


BATCH = 50


MAX_BATCHES = 6


SECTIONS = 8


Key = tuple[datetime, str, str]


OLDEST_CHECKED = 2000


@dataclass(frozen=True)
class Room:
    space_id: str
    name: str
    kind: str
    archived: bool
    since: int


@dataclass(frozen=True)
class Viewer:
    """What one person may see, worked out once per search with the helpers the message list uses."""

    principal_id: str
    rooms: dict[str, Room]
    labels: frozenset[int]

    def can_read(self, space_id: str, epoch: int, label_ids: Iterable[int] | None) -> bool:
        room = self.rooms.get(space_id)
        return room is not None and epoch >= room.since and label_set_readable(label_ids or [], self.labels)


def load_viewer(conn, principal_id: str) -> Viewer:
    from session_svc.access.viewer_access.rooms import require_active_principal

    person = require_active_principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    expire_wall_crossings(conn, principal_id=principal_id)
    rooms = conn.execute(
        """select s.space_id, s.name, s.kind, s.archived_at is not null as archived, m.joined_epoch
           from space_member m join space s using (space_id) where m.principal_id = %s""",
        (principal_id,),
    ).fetchall()
    return Viewer(
        principal_id,
        {
            r["space_id"]: Room(
                r["space_id"],
                r["name"],
                r["kind"],
                r["archived"],
                r["joined_epoch"] if r["kind"] == "private" else 0,
            )
            for r in rooms
        },
        viewer_permitted(conn, principal_id),
    )
