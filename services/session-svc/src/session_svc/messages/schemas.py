from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class MessageIn(BaseModel):
    author: str
    kind: Literal["chat", "agent", "event", "task", "approval"] = "chat"
    body: dict
    task_id: str | None = None
    thread_root_id: str | None = None
    artifact_ids: list[str] = Field(default_factory=list, max_length=50)


class ShareIn(BaseModel):
    target_space_id: str
    shared_by: str


class ArtifactIn(BaseModel):
    space_id: str
    epoch: int
    task_id: str | None = None
    label_ids: list[int]
    uri: str
    kind: str
    name: str
    size_bytes: int | None = None
    series_id: str | None = None
    parent_artifact_id: str | None = None
    revise_same_name: bool = False
    title: str | None = None
    mime_type: str | None = None
    content_sha256: str | None = None
    render_mode: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)
