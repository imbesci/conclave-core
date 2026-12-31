from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.diagrams.access import (
    _can_viewer_read_row,
    _load_inline_elements,
    _require_viewer_diagram_meta,
    _true_latest_meta,
)
from session_svc.diagrams.live_editing.hub import diagram_hub
from session_svc.diagrams.live_state import _read_live_state_readonly


class Access(Enum):
    OK = "ok"
    PAUSED = "paused"
    REVOKED = "revoked"


@dataclass(frozen=True)
class Sight:
    """What the viewer may see: from which epoch on, and with which labels."""

    first_epoch: int = 0
    label_ids: set[int] = field(default_factory=set)
    in_private_room: bool = False

    def sees_epoch(self, epoch: int) -> bool:
        return not self.in_private_room or epoch >= self.first_epoch

    def sees_event(self, event: dict[str, Any]) -> bool:
        epoch, label_ids = event.get("_vis_epoch"), event.get("_vis_labels")
        if isinstance(epoch, int) and not self.sees_epoch(epoch):
            return False
        return not label_ids or label_set_readable(label_ids, self.label_ids)


@dataclass(frozen=True)
class Snapshot:
    message: dict[str, Any]
    seq: int
    sight: Sight

    @property
    def is_live(self) -> bool:
        return self.message["live"]


@dataclass(frozen=True)
class ViewedDiagram:
    """One version of a diagram as one viewer opened it."""

    db: Database
    viewer: str
    series_id: str
    artifact_id: str

    def load_snapshot(self) -> Snapshot:
        """The drawing as it is being edited, or the saved version when this viewer can't follow the edits."""
        with self.db.tx() as conn:
            space, member, artifact, label_ids = _require_viewer_diagram_meta(
                conn, self.artifact_id, self.viewer
            )
            sight = Sight(int(member["joined_epoch"]), label_ids, space["kind"] == "private")
            latest = _true_latest_meta(conn, space["space_id"], self.series_id) or artifact
            live = _read_live_state_readonly(conn, latest)
            is_latest = artifact["artifact_id"] == latest["artifact_id"]
            sees_latest = _can_viewer_read_row(space, sight.first_epoch, label_ids, latest)
            if (
                is_latest
                and sees_latest
                and label_set_readable(live["vis_labels"], label_ids)
                and sight.sees_epoch(int(live["vis_epoch"]))
            ):
                return Snapshot(self._live_message(live), int(live["seq"]), sight)
            reason = "historical" if is_latest or sees_latest else "superseded"
            elements = _load_inline_elements(conn, artifact["artifact_id"])
            return Snapshot(self._saved_message(artifact, reason, elements), 0, sight)

    def check_access(self) -> tuple[Access, Sight]:
        """Whether the viewer may still follow the edits, asked with narrow queries (H2, C1, L11)."""
        with self.db.tx() as conn:
            try:
                space, member, _, label_ids = _require_viewer_diagram_meta(
                    conn, self.artifact_id, self.viewer
                )
            except HTTPException:
                return Access.REVOKED, Sight()
            sight = Sight(int(member["joined_epoch"]), label_ids, space["kind"] == "private")
            latest = _true_latest_meta(conn, space["space_id"], self.series_id)
            if latest is None:
                return Access.REVOKED, Sight()
            if not _can_viewer_read_row(space, sight.first_epoch, label_ids, latest):
                return Access.PAUSED, sight
            live = conn.execute(
                "select vis_epoch, vis_labels from diagram_live_state where series_id = %s",
                (self.series_id,),
            ).fetchone()
            if live is not None and not (
                label_set_readable(live["vis_labels"], label_ids) and sight.sees_epoch(int(live["vis_epoch"]))
            ):
                return Access.PAUSED, sight
            return Access.OK, sight

    def _live_message(self, live: dict[str, Any]) -> dict[str, Any]:
        return {
            "type": "diagram_snapshot",
            "series_id": self.series_id,
            "artifact_id": live["base_artifact_id"],
            "version": int(live["base_version"]),
            "seq": int(live["seq"]),
            "live": True,
            "elements": live["elements"],
            "dirty": bool(live["dirty"]),
            "dirty_by": str(live["dirty_by"] or ""),
            "collaborators": diagram_hub.collaborators_for(self.series_id),
        }

    def _saved_message(
        self, artifact: dict[str, Any], paused_reason: str, elements: list[dict[str, Any]]
    ) -> dict[str, Any]:
        return {
            "type": "diagram_snapshot",
            "series_id": self.series_id,
            "artifact_id": artifact["artifact_id"],
            "version": int(artifact["version"]),
            "seq": 0,
            "live": False,
            "paused_reason": paused_reason,
            "elements": elements,
            "dirty": False,
            "dirty_by": "",
            "collaborators": [],
        }


def open_diagram(db: Database, diagram_id: str, viewer: str) -> ViewedDiagram:
    with db.tx(bind_trace=False) as conn:
        _, _, artifact, _ = _require_viewer_diagram_meta(conn, diagram_id, viewer)
        return ViewedDiagram(db, viewer, str(artifact["series_id"]), str(artifact["artifact_id"]))
