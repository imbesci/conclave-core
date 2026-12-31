from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class _RoomBusy(Exception):
    """As many workflows as may run at once in the room are at work; this one waits."""


class ClaimIn(BaseModel):
    limit: int = Field(default=4, ge=1, le=20)
    queued: bool = True


class LaunchFailedIn(BaseModel):
    error: str = "could not start"
    refused: bool = False


class ResultIn(BaseModel):
    result: dict[str, Any] | None = None
    error: str | None = None
    usage: dict[str, Any] | None = None
