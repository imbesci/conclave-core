from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ApprovalIn(BaseModel):
    task_id: str
    tool: str
    args_digest: str
    summary: dict
    ttl_minutes: int | None = Field(default=None, ge=1, le=43200)


class DecisionIn(BaseModel):
    principal_id: str
    allow: bool
    reason: str | None = Field(default=None, max_length=1000)


class DeliveryIn(BaseModel):
    status: Literal["failed", "blocked", "unconfirmed"]
    outbox_id: str = Field(min_length=1, max_length=120)
    reason: str = ""
