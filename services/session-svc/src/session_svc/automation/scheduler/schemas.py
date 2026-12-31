from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class PlaybookTriggerIn(BaseModel):
    trigger_kind: Literal["scheduled", "manual"] = "scheduled"
    triggered_by: str | None = None
    space_id: str | None = None
    input: str = Field(default="", max_length=4000)
    idempotency_key: str | None = Field(default=None, max_length=200)
