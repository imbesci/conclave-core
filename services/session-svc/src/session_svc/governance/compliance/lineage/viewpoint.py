from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.access.viewer_access.approvals import compliance_may_see_space_item
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.access.viewer_access.threads import hidden_thread_roots, thread_root_visible
from session_svc.governance.compliance.lineage.subject import Asked, Subject
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


@dataclass(frozen=True)
class Viewer:
    person: dict[str, Any]
    principal_id: str
    label_ids: set[int]


@dataclass(frozen=True)
class Viewpoint:
    """What the viewer may see of the origin: all of it for compliance, else what they can open in this room."""

    viewer: Viewer
    space: dict[str, Any]
    first_epoch: int
    sees_everything: bool

    def visible(self, conn, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if self.sees_everything:
            return rows
        here = [
            row
            for row in rows
            if row["space_id"] == self.space["space_id"] and row["epoch"] >= self.first_epoch
        ]
        hidden = hidden_thread_roots(
            conn,
            self.space,
            self.first_epoch,
            self.viewer.label_ids,
            {row.get("thread_root_id") for row in here},
        )
        return [
            row
            for row in here
            if row.get("thread_root_id") not in hidden and self.can_read(row.get("label_ids") or [])
        ]

    def can_read(self, label_ids: list[int]) -> bool:
        return self.sees_everything or label_set_readable(label_ids, self.viewer.label_ids)


def load_viewer(conn, principal_id: str) -> Viewer:
    person = require_active_principal(conn, principal_id)
    expire_wall_crossings(conn, principal_id=principal_id)
    return Viewer(person, principal_id, set(viewer_permitted(conn, principal_id)))


def view_from(conn, viewer: Viewer, asked: Asked, subject: Subject) -> Viewpoint:
    """The viewer's view of the subject, refused as unknown if they may not see the subject itself."""
    space = conn.execute("select * from space where space_id = %s", (subject.space_id,)).fetchone()
    member = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (subject.space_id, viewer.principal_id),
    ).fetchone()
    sees_everything = compliance_may_see_space_item(
        conn,
        space,
        viewer.principal_id,
        person=viewer.person,
        message_id=asked.message_id,
        approval=subject.approval,
        task_id=subject.root_task_id if (asked.task_id or asked.approval_id) else None,
    )
    first_epoch = int(member["joined_epoch"]) if member and space["kind"] == "private" else 0
    view = Viewpoint(viewer, space, first_epoch, sees_everything)
    if not sees_everything and not (
        member
        and subject.epoch >= first_epoch
        and view.can_read(subject.label_ids)
        and thread_root_visible(conn, space, first_epoch, viewer.label_ids, subject.thread_root_id)
    ):
        raise HTTPException(404, "not found")
    return view
