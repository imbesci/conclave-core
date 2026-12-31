from __future__ import annotations

import logging
from typing import Literal

from pydantic import BaseModel, Field

from session_svc.documents.artifacts.render_modes import MAX_INLINE_ARTIFACT_BYTES, VALID_INTERACTIVE_MODES
from session_svc.files.stored_files import StoredFile

log = logging.getLogger("conclave.reviews")


PURPOSE = "review.apply"


TEXT_MODES = VALID_INTERACTIVE_MODES | {"text", "csv", "json"}


OFFICE_MODES = frozenset({"docx", "xlsx", "pptx"})


MAX_PROMPT_CHARS = 200_000


LEASE_SECONDS = 120


MAX_ATTEMPTS = 3


ACTIVE = ("running", "ready", "applying")


READ_TOOLS = [
    "artifacts.read",
    "room_files.search",
    "room_files.read",
    "docs.search",
    "docs.read",
    "store1.search",
    "store1.get",
    "store1.aggregate",
    "crm.search",
    "crm.get",
    "skills.load",
]


class Block(BaseModel):
    ref: str = Field(min_length=1, max_length=200)
    text: str = Field(max_length=40_000)


class ApplyIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    comment_ids: list[str] = Field(min_length=1, max_length=25)
    comments_on: str | None = Field(default=None, max_length=120)
    instruction: str = Field(default="", max_length=4000)
    role: Literal["lead", "analyst", "researcher", "reviewer"] = "lead"
    model_id: str | None = Field(default=None, max_length=200)
    thinking_level: str | None = Field(default=None, max_length=20)
    blocks: list[Block] | None = Field(default=None, max_length=6000)
    content: str | None = Field(default=None, max_length=MAX_INLINE_ARTIFACT_BYTES)
    partial: bool = False


class ActorIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)


class ReviewClaimIn(BaseModel):
    limit: int = Field(default=2, ge=1, le=10)


class Change(BaseModel):
    comment_id: str = Field(max_length=120)
    status: Literal["applied", "refused"]
    place: str = Field(default="", max_length=300)
    before: str = Field(default="", max_length=20_000)
    after: str = Field(default="", max_length=20_000)
    reason: str = Field(default="", max_length=600)


class AppliedIn(BaseModel):
    attempt: int = Field(ge=1)
    changes: list[Change] = Field(default_factory=list, max_length=600)
    file: StoredFile | None = None
    error: str | None = Field(default=None, max_length=600)


class TextIn(BaseModel):
    attempt: int = Field(ge=1)
    content: str = Field(max_length=2_000_000)


class DirectEditIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=MAX_INLINE_ARTIFACT_BYTES)
    title: str | None = Field(default=None, max_length=160)
    note: str = Field(default="", max_length=500)
    overwrite: bool = False
    file: StoredFile | None = None


class CompareIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    content: str = Field(max_length=MAX_INLINE_ARTIFACT_BYTES)
