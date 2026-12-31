from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.spaces.epochs import epoch_info


class RowChecks:
    """Whether a memory that is already there still counts, and whether the new one may retire it."""

    def __init__(
        self,
        conn,
        task: dict[str, Any],
        space: dict[str, Any],
        scope: str,
        requester: str,
        quote_min_epoch: int,
        *,
        has_proof: bool,
        authority: str,
    ) -> None:
        self.scope = scope
        self.now = datetime.now(UTC)
        self.viewer_permitted = set(viewer_permitted(conn, requester))
        info = epoch_info(conn, space["space_id"], int(task["epoch"]))
        self.permitted = (set(info["permitted_label_ids"]) if info else set()) & self.viewer_permitted
        self.task_epoch = int(task["epoch"])
        self.stale_task_epoch = self.task_epoch != int(space["current_epoch"])
        self.quote_min_epoch = quote_min_epoch
        self.has_proof = has_proof
        self.authority = authority

    def newer_epoch(self, row: dict[str, Any]) -> bool:
        return self.scope == "session" and int(row.get("epoch") or 1) > self.task_epoch

    def past_valid_until(self, row: dict[str, Any]) -> bool:
        return bool(row.get("valid_until") and row["valid_until"] <= self.now)

    def before_quote_epoch(self, row: dict[str, Any]) -> bool:
        if self.scope != "session":
            return False
        return int(row.get("epoch") or 1) < self.quote_min_epoch

    def readable_now(self, row: dict[str, Any]) -> bool:
        return label_set_readable(row.get("label_ids") or [], self.permitted)

    def unreadable_by_owner(self, row: dict[str, Any]) -> bool:
        return not label_set_readable(row.get("label_ids") or [], self.viewer_permitted)

    def ineligible(self, row: dict[str, Any]) -> bool:
        return self.past_valid_until(row) or self.before_quote_epoch(row) or not self.readable_now(row)

    def can_retire_ineligible(self, row: dict[str, Any]) -> bool:
        if self.stale_task_epoch:
            return False
        if self.past_valid_until(row):
            return True
        if (
            self.before_quote_epoch(row)
            or (self.scope == "session" and not self.readable_now(row))
            or (self.scope == "personal" and self.unreadable_by_owner(row))
        ):
            return bool(self.has_proof and (row["authority"] != "directive" or self.authority == "directive"))
        return False
