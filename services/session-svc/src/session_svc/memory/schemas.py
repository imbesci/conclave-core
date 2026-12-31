from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class UserMemoryCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    scope: Literal["personal", "session", "space", "division"] = "personal"
    space_id: str | None = Field(default=None, max_length=120)
    division_id: str | None = Field(default=None, max_length=120)
    thread_root_id: str | None = Field(default=None, max_length=120)
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] = "preference"
    authority: Literal["directive", "data"] = "directive"
    title: str = Field(default="", max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    subject_key: str = Field(default="", max_length=96)
    keywords: list[str] = Field(default_factory=list, max_length=16)
    shared_room_opt_in: bool = False
    pinned: bool = False
    valid_until: datetime | None = None


class UserMemoryPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str | None = Field(default=None, max_length=160)
    body: str | None = Field(default=None, min_length=1, max_length=4000)
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] | None = None
    authority: Literal["directive", "data"] | None = None
    subject_key: str | None = Field(default=None, max_length=96)
    keywords: list[str] | None = Field(default=None, max_length=16)
    shared_room_opt_in: bool | None = None
    valid_until: datetime | None = None
    clear_valid_until: bool = False
    status: Literal["active", "candidate", "removed"] | None = None
    change_note: str = Field(default="", max_length=240)


class ActorActionIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    authority: Literal["directive", "data"] | None = None
    confirm_untrusted: bool = False


class PreflightEligibleIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    thread_root_id: str | None = Field(default=None, max_length=120)
    prompt: str = Field(default="", max_length=20_000)


class MemoryContextIn(BaseModel):
    prompt: str = Field(default="", max_length=20_000)


class MemorySearchIn(BaseModel):
    query: str = Field(default="", max_length=1000)
    scope: Literal["session", "personal", "shared", "space", "division"] | None = None
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] | None = None
    limit: int = Field(default=8, ge=1, le=20)


class AgentRememberIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=160)
    scope: Literal["session", "personal"] = "session"
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] = "correction"
    title: str = Field(default="", max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    subject_key: str = Field(default="", max_length=96)
    keywords: list[str] = Field(default_factory=list, max_length=16)
    quote: str = Field(default="", max_length=1000)
    source_message_id: str | None = Field(default=None, max_length=120)
    source_steer_id: str | None = Field(default=None, max_length=120)
    explicit_permanent: bool = False


class AgentUpdateIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=160)
    title: str | None = Field(default=None, max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    keywords: list[str] | None = Field(default=None, max_length=16)
    quote: str = Field(default="", max_length=1000)
    source_message_id: str | None = Field(default=None, max_length=120)
    rationale: str = Field(default="", max_length=240)


class AgentRemoveRequestIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=160)
    rationale: str = Field(default="", max_length=500)


class ExtractedMemoryItem(BaseModel):
    scope: Literal["session", "personal"] = "session"
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] = "correction"
    title: str = Field(default="", max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    subject_key: str = Field(default="", max_length=96)
    keywords: list[str] = Field(default_factory=list, max_length=16)
    quote: str = Field(default="", max_length=1000)
    source_message_id: str | None = Field(default=None, max_length=120)
    source_steer_id: str | None = Field(default=None, max_length=120)
    explicit_permanent: bool = False


class ExtractMemoriesIn(BaseModel):
    items: list[ExtractedMemoryItem] = Field(default_factory=list, max_length=8)
    extract_key: str | None = Field(default=None, max_length=160)


class ShareCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    recipient_ids: list[str] = Field(min_length=1, max_length=25)
    note: str = Field(default="", max_length=400)


class ShareRespondIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    action: Literal["accept", "reaccept", "decline", "mute"]


class PublishMemoryIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    request_kind: Literal["upgrade_room_directive", "publish_space", "publish_division"]
    target_space_id: str | None = Field(default=None, max_length=120)
    target_division_id: str | None = Field(default=None, max_length=120)
    target_authority: Literal["directive", "data"] = "data"
    rationale: str = Field(default="", max_length=500)


class DecideMemoryChangeIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    allow: bool
    reason: str = Field(default="", max_length=500)
    reviewed_sha256: str | None = Field(default=None, max_length=128)


class EmbeddingUpsertItem(BaseModel):
    memory_id: str = Field(min_length=1, max_length=120)
    model_id: str = Field(min_length=1, max_length=160)
    content_sha256: str = Field(min_length=1, max_length=128)
    vector: list[float] = Field(min_length=32, max_length=4096)


class EmbeddingBatchIn(BaseModel):
    items: list[EmbeddingUpsertItem] = Field(default_factory=list, max_length=64)
    run_backfill: bool = False
