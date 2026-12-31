from __future__ import annotations

from pydantic import BaseModel, Field


class DraftsIn(BaseModel):
    """The questions behind an answer, or the one named."""

    viewer: str = Field(min_length=1, max_length=120)
    message_id: str | None = Field(default=None, max_length=120)
    task_id: str | None = Field(default=None, max_length=120)
    object_ref: str | None = Field(default=None, max_length=256)
