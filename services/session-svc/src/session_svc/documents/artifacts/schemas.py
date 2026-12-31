from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.documents.artifacts.render_modes import MAX_INLINE_ARTIFACT_BYTES
from session_svc.files.text.storage import MAX_FILE_BYTES, MAX_INLINE_SECTIONS, MAX_PAGES


class TaskArtifactCreateIn(BaseModel):
    render_mode: Literal["chart", "html", "svg", "mermaid", "markdown"]
    title: str = Field(min_length=1, max_length=160)
    name: str | None = Field(default=None, max_length=180)
    content: str = Field(min_length=1, max_length=MAX_INLINE_ARTIFACT_BYTES)
    description: str = Field(default="", max_length=400)
    summary: str = Field(default="", max_length=400)
    series_id: str | None = Field(default=None, max_length=120)
    parent_artifact_id: str | None = Field(default=None, max_length=120)


class ArtifactEditPatch(BaseModel):
    find: str = Field(min_length=1, max_length=40_000)
    replace: str = Field(max_length=40_000)


class TaskArtifactReviseIn(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    content: str | None = Field(default=None, max_length=MAX_INLINE_ARTIFACT_BYTES)
    edits: list[ArtifactEditPatch] = Field(default_factory=list, max_length=25)
    summary: str = Field(default="", max_length=400)


class HumanArtifactVersionIn(BaseModel):
    uploaded_by: str = Field(min_length=1, max_length=120)
    uri: str = Field(min_length=1, max_length=1024)
    name: str | None = Field(default=None, max_length=240)
    kind: str | None = Field(default=None, max_length=40)
    size_bytes: int = Field(ge=0, le=MAX_FILE_BYTES)
    page_count: int | None = Field(default=None, ge=0, le=MAX_PAGES)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[dict[str, Any]] = Field(default_factory=list, max_length=MAX_INLINE_SECTIONS)
    text_pending: bool = False
    notice: str = Field(default="", max_length=600)
    note: str = Field(default="", max_length=500)
    post_message: bool = True
    only_if_latest: bool = False
    source: Literal["editor", "tracked_changes"] = "editor"


class ArtifactReviseCheckIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    include_open_comments: bool = True
