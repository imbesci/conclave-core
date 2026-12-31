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


CHILD_DENIED_TOOLS = frozenset(
    {
        "sandbox.reset",
        "sandbox.release",
        "sandbox.copy_from_subagent",
        "conclave.start_session",
        "conclave.copy_to_room",
        "conclave.create_grid",
        "conclave.post_to_room",
        "conclave.save_draft",
        "conclave.create_room",
        "conclave.invite_member",
        "conclave.fork_room",
        "conclave.update_room",
        "conclave.promote_item",
        "grids.add_columns",
        "grids.add_files",
        "grids.rerun",
        "grids.stop",
        "monitors.update",
        "monitors.resume",
        "monitors.check_now",
        "monitors.follow",
        "monitors.delete",
        "widgets.add",
        "widgets.update",
        "calculators.propose_promotion",
        "workflows.run",
        "memory.remember",
        "memory.update",
        "memory.request_removal",
        "memory.pin",
        "memory.unpin",
        "comments.add",
        "comments.resolve",
        "reviews.apply_comments",
        "file_sources.import",
        "digest.mark",
        "notifications.manage",
        "actions.email_send",
        "actions.teams_send",
        "crm.create_note",
        "docs.publish",
        "admin.propose_feature_request",
        "compliance.propose_request",
    }
)
"""Tools a delegated task may never use, whatever its scope says: they wipe a session, or mutate platform state."""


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
    title: str | None = Field(
        default=None, description="What a lead calls the work it handed to this subagent"
    )
    scope: list[str]
    status: str
    created_at: datetime | None = None
    ended_at: datetime | None = None
    token_budget: int | None = None
    usage: dict[str, Any] = Field(default_factory=dict)
    purpose: str = Field(
        default="chat", description="chat, or the feature that started this run in the background"
    )
    purpose_ref: str | None = Field(default=None, description="The feature's own id for this run")
    result_schema: dict[str, Any] | None = Field(
        default=None,
        description="Set on background runs: the agent must end with a result matching this JSON schema",
    )
    unattended: bool = Field(
        default=False, description="Started by a schedule, with nobody in the conversation"
    )
    can_ask: bool = Field(
        default=False,
        description="Whether this run may put questions to the people in its room and wait for their answer",
    )
    disabled_feature_tools: list[str] = Field(
        default_factory=list,
        description="Tool patterns disabled for this task by firm-wide or scoped feature flag policy",
    )
    workflow_id: str | None = None
    workflow_instructions: str | None = None
    workflow_write_policy: str | None = None
    workflow_output_mode: str | None = None
    auto_title: bool = Field(
        default=False,
        description="Transient flag: true only on POST /v1/tasks when this task claimed auto-titling for a new personal session (GET returns false)",
    )


class TaskTokenRequest(BaseModel):
    task_id: str
    tool: str = Field(description="Namespaced tool, e.g. store1.search")
    approval_id: str | None = Field(
        default=None,
        description="Optional approved approval_id binding a service-workflow write or promoted tool mint to one exact approved call",
    )
    call_id: str | None = Field(
        default=None,
        description="Optional tool invocation call_id binding a promoted MCP tool mint to one exact call_digest",
    )
    args: dict[str, Any] | None = Field(
        default=None,
        description="Optional tool arguments verified against the approval row's args_digest when a tool is promoted",
    )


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
    args_digest: str | None = Field(
        default=None,
        description="When a promoted MCP tool requires approval, binds this token strictly to one approved args_digest",
    )
    call_id: str | None = Field(
        default=None,
        description="When a promoted MCP tool requires approval, binds this token strictly to one approved call_id",
    )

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


class EvidenceRef(BaseModel):
    """Points at the exact place a figure or statement came from. Every feature that cites something uses this shape.

    ``server`` and ``object_ref`` match a ``read_log`` row, so the citation drawer can open it with its usual live
    permission check. The other fields say where to look inside that source.
    """

    server: str = Field(description="store1, docs, crm, room_files, sandbox, artifacts, memory")
    object_ref: str = Field(max_length=300)
    task_id: str | None = Field(default=None, description="The run whose reads include this source")
    artifact_id: str | None = None
    page: int | None = Field(default=None, ge=1)
    sheet: str | None = Field(default=None, max_length=200)
    cell: str | None = Field(default=None, max_length=40, description="A cell or range, e.g. B7 or B7:D9")
    quote: str = Field(
        default="", max_length=1000, description="The words or value that support the claim, verbatim"
    )
