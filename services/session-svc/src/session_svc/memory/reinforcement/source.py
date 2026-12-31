from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from session_svc.memory.versions import add_memory_evidence


@dataclass
class Source:
    """What a memory was learned from: the message or steer, and the person's own words when core has verified them."""

    verified_message: dict[str, Any] | None
    quote: str
    steer_id: str | None
    message_id: str | None = None

    def find_message(self, conn, space: dict[str, Any], claimed_message_id: str | None) -> None:
        """Settle the message: the verified one, else the one the agent names if it is in this room."""
        if self.verified_message:
            self.message_id = self.verified_message["message_id"]
        if self.message_id is None and claimed_message_id:
            is_in_room = conn.execute(
                "select 1 from message where message_id = %s and space_id = %s",
                (claimed_message_id, space["space_id"]),
            ).fetchone()
            if is_in_room:
                self.message_id = claimed_message_id

    def record_evidence(
        self, conn, memory_id: str, kind: str, *, task: dict[str, Any], requester: str, label_ids: list[int]
    ) -> None:
        add_memory_evidence(
            conn,
            memory_id=memory_id,
            kind=kind,
            space_id=task["space_id"],
            message_id=self.message_id,
            task_id=task["task_id"],
            steer_id=self.steer_id,
            speaker_id=requester if self.verified_message else None,
            quote=self.quote if self.verified_message else "",
            label_ids=label_ids,
        )
