from __future__ import annotations

from collections.abc import Sequence

from session_svc.live.hub.live_hub import hub


def announce_memory_change(conn, space_id: str, epoch: int, label_ids: Sequence[int]) -> None:
    hub.publish_space_event(
        space_id, "memory", epoch=epoch, vis_epoch=epoch, vis_labels=list(label_ids), conn=conn
    )
