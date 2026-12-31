from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from session_svc.live.hub.live_hub import hub
from session_svc.spaces.promotion.collecting import _promote_artifact_row
from session_svc.spaces.promotion.schemas import PromoteIn, _check_labels_for_promote


class AlreadyCurrent(Exception):
    """Everybody in the room can see the item already, so there is nothing to promote."""

    def __init__(self, label_ids: Iterable[int]) -> None:
        super().__init__()
        self.label_ids = sorted(label_ids)


@dataclass
class Promotion:
    """An item from before some people joined a private room, on its way to everybody who is in the room now."""

    conn: object
    space: dict
    body: PromoteIn
    epoch: int
    room_floor: int
    min_epoch: int
    readable_labels: set[int]
    permitted_labels: set[int]
    from_epoch: int = 0
    labels: list[int] = field(default_factory=list)
    promoted_ids: list[str] = field(default_factory=list)

    @property
    def space_id(self) -> str:
        return self.space["space_id"]

    def start_from(self, epoch: int, label_ids: Iterable[int] | None) -> None:
        self.from_epoch = epoch
        if epoch >= self.epoch and epoch >= self.room_floor:
            raise AlreadyCurrent(label_ids or [])

    def check_labels(self, *, texts: list[str], sensitivity_labels: list[str], label_ids: set[int]) -> None:
        """Settle the labels that the item gets. Refuses when not everybody in the room may read them."""
        self.labels = _check_labels_for_promote(
            self.conn,
            space=self.space,
            actor=self.body.actor,
            cur_ep=self.epoch,
            permitted=self.permitted_labels,
            texts=texts,
            sensitivity_labels=sensitivity_labels,
            existing_label_ids=label_ids,
        )

    def promote_older_files(self, files: Iterable[dict]) -> None:
        for file in files:
            if int(file["epoch"]) < self.epoch:
                labels = sorted(set(file["label_ids"] or []) | set(self.labels))
                _promote_artifact_row(self.conn, file, cur_ep=self.epoch, labels=labels)
                self.promoted_ids.append(file["artifact_id"])

    def publish(self, kind: str) -> None:
        hub.publish_space_event(
            self.space_id,
            kind,
            epoch=self.epoch,
            vis_epoch=self.epoch,
            vis_labels=self.labels,
            conn=self.conn,
        )
