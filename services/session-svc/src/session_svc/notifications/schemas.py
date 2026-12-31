from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from session_svc.notifications import webpush  # noqa: F401
from session_svc.notifications.preferences import CATEGORIES, OUTSIDE

_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class MarkIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    ids: list[str] = Field(default_factory=list, max_length=200)
    all: bool = False
    action: Literal["read", "unread", "clear"] = "read"
    approval_id: str | None = Field(default=None, max_length=100)
    link: str | None = Field(default=None, max_length=500)


class RoomIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    message_id: str | None = Field(default=None, max_length=100)
    thread_root_id: str | None = Field(default=None, max_length=100)
    unread: bool = False
    muted: bool | None = None


class PreferencesIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    channels: dict[str, dict[str, bool]] | None = None
    time_zone: str | None = Field(default=None, max_length=60)
    only_if_unset: bool = False
    quiet_enabled: bool | None = None
    quiet_start: str | None = None
    quiet_end: str | None = None
    urgent_in_quiet: bool | None = None
    brief_enabled: bool | None = None
    brief_time: str | None = None
    brief_days: list[int] | None = Field(default=None, max_length=7)
    brief_channels: list[Literal["push", "email", "teams"]] | None = Field(default=None, max_length=3)
    brief_when_empty: Literal["short", "none"] | None = None

    @field_validator("quiet_start", "quiet_end", "brief_time")
    @classmethod
    def _clock(cls, v: str | None) -> str | None:
        if v is not None and not _TIME.fullmatch(v):
            raise ValueError("use HH:MM")
        return v

    @field_validator("brief_days")
    @classmethod
    def _days(cls, v: list[int] | None) -> list[int] | None:
        if v is not None and any(d < 1 or d > 7 for d in v):
            raise ValueError("days are 1 (Monday) to 7")
        return sorted(set(v)) if v is not None else None

    @field_validator("channels")
    @classmethod
    def _known(cls, v: dict[str, dict[str, bool]] | None) -> dict[str, dict[str, bool]] | None:
        known = {c for c, _, _ in CATEGORIES}
        if v is not None and any(
            c not in known or any(ch not in OUTSIDE for ch in chs) for c, chs in v.items()
        ):
            raise ValueError("unknown category or channel")
        return v


class PushIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    endpoint: str = Field(min_length=10, max_length=1000)
    p256dh: str = Field(default="", max_length=200)
    auth: str = Field(default="", max_length=100)
    device: str = Field(default="", max_length=80)


class ChannelIn(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    enabled: bool | None = None
    allow_body: bool | None = None
    allow_decisions: bool | None = None


class PolicyOutsideIn(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    allowed: bool


class UnsubscribeIn(BaseModel):
    token: str = Field(min_length=20, max_length=100)
