from __future__ import annotations

from typing import Any, Literal

from conclave_service import require_caller_roles
from pydantic import BaseModel, Field

from session_svc.tasks.creation.attached_files import MAX_ATTACHED_ARTIFACTS

_AGENTS_WORKER_OR_CORE = require_caller_roles("agents:conclave-agents-worker", "core:conclave-core")


_AGENTS = require_caller_roles("agents:conclave-agents-worker", "agents:conclave-agents-api")


class AutoTitleIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)


class TaskIn(BaseModel):
    space_id: str | None = None
    requested_by: str | None = None
    agent_role: str
    parent_task_id: str | None = None
    title: str | None = Field(
        default=None, max_length=120, description="What a lead calls the work it hands over"
    )
    prompt: str | None = Field(
        default=None, max_length=120_000, description="Optional prompt text to screen & taint before launch"
    )
    thread_root_id: str | None = None
    allowed_tools: list[str] | None = None
    source_artifact_ids: list[str] = Field(default_factory=list, max_length=MAX_ATTACHED_ARTIFACTS)
    source_taint_label_ids: list[int] = Field(default_factory=list, max_length=200)
    check_answer: bool = Field(
        default=False, description="Check the answer's figures against its sources when it lands"
    )
    can_ask: bool = Field(
        default=False, description="Somebody is in the conversation, in an app that can show a question"
    )


class SteerScreenIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    text: str = Field(min_length=1, max_length=120_000)
    mode: Literal["steer", "follow_up"] = "steer"
    steer_id: str | None = Field(default=None, max_length=80)


class AtWorkIn(BaseModel):
    after: str = ""
    limit: int = Field(default=500, ge=1, le=1000)


class RunIdsIn(BaseModel):
    task_ids: list[str] = Field(max_length=1000)


class StoppedIn(BaseModel):
    task_ids: list[str] = Field(max_length=1000)


class StatusIn(BaseModel):
    status: Literal["done", "cancelled", "failed"]
    usage: dict[str, Any] | None = None


class ReadItem(BaseModel):
    label_id: int | None = None
    object_ref: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class ReadsIn(BaseModel):
    server: str
    items: list[ReadItem]


class DeliverIn(BaseModel):
    body: dict
    author: str = "agent:lead"
    failed: bool = False
    usage: dict[str, Any] | None = None
