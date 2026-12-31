from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from session_svc.files.text.storage import MAX_INLINE_SECTIONS, MAX_PAGES, MAX_SECTIONS, SectionIn


class ClaimIn(BaseModel):
    kinds: list[str] = Field(default_factory=list, max_length=20)


class LayoutIn(BaseModel):
    page: int = Field(ge=1, le=MAX_PAGES)
    lines: list[tuple[str, float, float, float, float]] = Field(max_length=2_000)


class AppendIn(BaseModel):
    claim: str = Field(min_length=1, max_length=80)
    from_ord: int = Field(ge=0, le=MAX_SECTIONS)
    sections: list[SectionIn] = Field(default_factory=list, max_length=MAX_INLINE_SECTIONS)
    pages_read: int = Field(default=0, ge=0, le=1_000_000)
    layouts: list[LayoutIn] = Field(default_factory=list, max_length=100)


class FinishIn(BaseModel):
    claim: str = Field(min_length=1, max_length=80)
    page_count: int | None = Field(default=None, ge=0, le=MAX_PAGES)
    meta: dict[str, Any] = Field(default_factory=dict)
    notice: str = Field(default="", max_length=600)


class FailIn(BaseModel):
    claim: str = Field(min_length=1, max_length=80)
    error: str = Field(min_length=1, max_length=400)
    retry: bool = False
    discard: bool = False


class ReadAgainIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
