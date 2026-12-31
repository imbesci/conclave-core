from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ConnectionIn(BaseModel):
    workspace_id: str = Field(default="", max_length=200)
    workspace_name: str = Field(default="", max_length=200)
    bot_name: str = Field(default="", max_length=200)
    state: Literal["ok", "error"] = "ok"
    detail: str = Field(default="", max_length=300)


class ChatEventIn(BaseModel):
    event_id: str = Field(min_length=1, max_length=300)
    type: Literal["message", "decide", "installed"]
    workspace_id: str = Field(min_length=1, max_length=200)
    user_id: str = Field(default="", max_length=200)
    user_name: str = Field(default="", max_length=200)
    scope: Literal["personal", "channel"]
    conversation_id: str = Field(min_length=1, max_length=400)
    thread_ref: str = Field(default="", max_length=400)
    service_url: str = Field(default="", max_length=300)
    service_url_verified: bool | None = None
    text: str = Field(default="", max_length=12_000)
    approval_id: str = Field(default="", max_length=100)
    allow: bool | None = None


class ClaimIn(BaseModel):
    limit: int = Field(default=10, ge=1, le=25)


class SentIn(BaseModel):
    attempt: int = Field(ge=1, le=100)
    ok: bool
    error: str = Field(default="", max_length=300)
    retry_after: float | None = Field(default=None, ge=0, le=86_400)
    gone: bool = False
    ref: str = Field(default="", max_length=200)


class LinkIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    token: str = Field(min_length=20, max_length=100)


class UnlinkIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
