from __future__ import annotations

from pydantic import BaseModel, Field


class WallCrossingIn(BaseModel):
    principal_id: str
    space_id: str
    requested_by: str
    purpose: str = Field(min_length=3, max_length=1000)
    duration_hours: int = Field(default=72, ge=1, le=720)


class WallCrossingDecision(BaseModel):
    approver: str
    allow: bool
    duration_hours: int | None = Field(default=None, ge=1, le=720)
    auto_join: bool = True


class RevokeIn(BaseModel):
    revoked_by: str


class BarrierConflictIn(BaseModel):
    actor: str
    barrier_a: str = Field(min_length=1, max_length=64)
    barrier_b: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)


class ReleaseIn(BaseModel):
    source_message_id: str
    target_space_id: str
    requested_by: str
    redacted_text: str = Field(min_length=1, max_length=16000)
    justification: str = Field(min_length=3, max_length=2000)


class ReleaseDecision(BaseModel):
    approver: str
    allow: bool
