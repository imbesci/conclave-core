from __future__ import annotations

from typing import Literal

from conclave_labels import label_set_readable
from fastapi import HTTPException
from pydantic import BaseModel, Field

from session_svc.governance.content_guard.checking import classify_and_check_room_content

PROMOTE_BLOCKED_REASON = "Not everyone in this room can access everything this item uses."


class PromoteIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    kind: Literal["artifact", "message", "thread", "grid", "memory"]
    item_id: str = Field(min_length=1, max_length=120)


def _raise_promote_blocked() -> None:
    raise HTTPException(
        403,
        {
            "error": "promote_blocked",
            "reason": PROMOTE_BLOCKED_REASON,
        },
    )


def _check_labels_for_promote(
    conn,
    *,
    space: dict,
    actor: str,
    cur_ep: int,
    permitted: set[int],
    texts: list[str],
    sensitivity_labels: list[str],
    existing_label_ids: set[int],
) -> list[int]:
    try:
        labels = classify_and_check_room_content(
            conn,
            space=space,
            actor=actor,
            texts=texts,
            sensitivity_labels=sensitivity_labels,
            existing_label_ids=existing_label_ids,
            epoch=cur_ep,
            enforce_actor=True,
            enforce_epoch=True,
            include_space_admission=bool(space.get("admission")),
        )
    except HTTPException as exc:
        if exc.status_code == 403:
            _raise_promote_blocked()
        raise
    if not label_set_readable(labels, permitted):
        _raise_promote_blocked()
    return labels
