from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class NewTask:
    """A run someone wants to start: a root task in a room, or a subagent when it has a parent task."""

    agent_role: str
    space_id: str | None = None
    requested_by: str | None = None
    parent_task_id: str | None = None
    title: str | None = None
    prompt: str | None = None
    thread_root_id: str | None = None
    allowed_tools: list[str] | None = None
    source_artifact_ids: list[str] | None = None
    source_taint_label_ids: list[int] | None = None
    allow_service_requester: bool = False
    purpose: str = "chat"
    purpose_ref: str | None = None
    result_schema: dict[str, Any] | None = None
    check_answer: bool = False
    can_ask: bool = False


@dataclass(frozen=True)
class TaskPlace:
    """Where the task runs, for whom, and which tools it may use there."""

    space_id: str
    epoch: int
    requested_by: str
    scope: list[str]
    purpose: str
    purpose_ref: str | None
    thread_root_id: str | None = None
    parent_task_id: str | None = None
    root_task_id: str | None = None
    can_ask: bool = False
    prompt_label_ids: list[int] = field(default_factory=list)
