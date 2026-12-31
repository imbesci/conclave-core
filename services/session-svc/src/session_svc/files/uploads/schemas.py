from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from session_svc.files.text.storage import MAX_FILE_BYTES, MAX_INLINE_SECTIONS, MAX_PAGES, SectionIn
from session_svc.files.uploads.limits import MAX_KNOWN_HASHES


class SpaceUploadIn(BaseModel):
    uploaded_by: str = Field(min_length=1, max_length=120)
    uri: str = Field(min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(min_length=1, max_length=40)
    size_bytes: int = Field(ge=0, le=MAX_FILE_BYTES)
    page_count: int | None = Field(default=None, ge=0, le=MAX_PAGES)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[SectionIn] = Field(default_factory=list, max_length=MAX_INLINE_SECTIONS)
    text_pending: bool = False
    notice: str = Field(default="", max_length=600)
    skip_known: bool = False
    post_message: bool = True
    caption: str | None = Field(default=None, max_length=2000)
    label_groups: list[str] = Field(default_factory=list, max_length=50)
    source_any_of_groups: list[str] = Field(default_factory=list, max_length=100)
    sensitivity_labels: list[str] = Field(default_factory=list, max_length=50)
    idempotency_key: str = Field(default="", max_length=240)


class KnownFilesIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    sha256s: list[str] = Field(min_length=1, max_length=MAX_KNOWN_HASHES)
