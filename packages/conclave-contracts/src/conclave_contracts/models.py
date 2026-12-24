from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class SpaceKind(StrEnum):
    PERSONAL = "personal"
    PRIVATE = "private"
    DIVISION = "division"


def server_of_tool(tool: str) -> str:
    """Tools are namespaced ``<server>.<tool>``; the server is the token audience."""
    server, _, name = tool.partition(".")
    if not server or not name:
        raise ValueError(f"tool name must be '<server>.<tool>': {tool!r}")
    return server


def tool_matches(pattern: str, tool: str) -> bool:
    """``sandbox.*`` matches every sandbox tool; otherwise names must be equal."""
    if pattern.endswith(".*"):
        return tool.startswith(pattern[:-1])
    return pattern == tool


class EpochInfo(BaseModel):
    space_id: str
    epoch: int
    kind: SpaceKind
    participants: list[str]
    permitted_label_ids: list[int]
    plabels_hash: str
    ended: bool = False
    end_reason: str | None = None
    division_id: str | None = None


class AgentDefinition(BaseModel):
    """Agents as code: each role declares the tools its job needs. Versioned so a running task keeps its definition."""

    role: str
    version: int
    tools: list[str]
    model: str | None = None
    description: str = ""


class TaskRecord(BaseModel):
    task_id: str
    space_id: str
    epoch: int
    requested_by: str
    agent_role: str
    agent_version: int
    parent_task_id: str | None = None
    root_task_id: str
    scope: list[str]
    status: str
    created_at: datetime | None = None
    token_budget: int | None = None
    usage: dict[str, Any] = Field(default_factory=dict)


class TaskTokenRequest(BaseModel):
    task_id: str
    tool: str = Field(description="Namespaced tool, e.g. store1.search")


class TaskTokenClaims(BaseModel):
    iss: str
    aud: str
    sub: str = Field(description="task:<task_id>")
    jti: str
    iat: int
    exp: int
    space: str
    epoch: int
    requested_by: str
    agent: str
    scope: str = Field(description="Space-separated tool names this token allows")
    plabels_hash: str
    root_task: str

    @property
    def task_id(self) -> str:
        return self.sub.removeprefix("task:")

    def allows(self, tool: str) -> bool:
        return tool in self.scope.split()


class TaskTokenResponse(BaseModel):
    token: str
    expires_at: int
    audience: str


class LabeledItem(BaseModel):
    """One record a data server returns. ``label_id`` is the record's catalog label."""

    id: str
    label_id: int
    title: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class ToolResultMeta(BaseModel):
    """Attached to every MCP result under ``_meta.conclave``; the harness adds ``label_ids`` to the context's label set."""

    label_ids: list[int] = Field(default_factory=list)
    server: str
    epoch: int
    task_id: str
    artifact_ids: list[str] = Field(default_factory=list)
    status: Literal["ok", "approval_required", "declined"] = Field(
        default="ok",
        description="approval_required: the harness waits for the approval signal, then repeats the same call",
    )
    approval_id: str | None = None


class ArtifactRecord(BaseModel):
    artifact_id: str
    space_id: str
    epoch: int
    task_id: str | None
    label_ids: list[int]
    uri: str
    kind: str
    name: str
    size_bytes: int | None = None
