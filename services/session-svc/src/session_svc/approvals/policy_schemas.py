from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ApprovalStageSpec(BaseModel):
    role: Literal["requester", "peer", "space_member", "division_admin", "compliance", "access_role"]
    division_id: str | None = None
    role_id: str | None = Field(default=None, max_length=120)


class ApprovalPolicyIn(BaseModel):
    actor: str
    policy_id: str | None = None
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    owner_tier: Literal["platform", "compliance", "division"] = "division"
    division_id: str | None = None
    space_kind: Literal["personal", "private", "division"] | None = None
    space_id: str | None = None
    tool_pattern: str = Field(min_length=3, max_length=120)
    require_when_untrusted_only: bool = False
    label_groups: list[str] = Field(default_factory=list)
    arg_rules: dict[str, Any] = Field(default_factory=dict)
    stages: list[ApprovalStageSpec] = Field(min_length=1, max_length=4)
    ttl_minutes: int = Field(default=4320, ge=1, le=43200)
    enabled: bool = True


class ApprovalPolicyToggleIn(BaseModel):
    actor: str
    enabled: bool


class SimulateApprovalIn(BaseModel):
    actor: str = Field(min_length=1)
    space_id: str
    tool: str
    label_ids: list[int] = Field(default_factory=list)
    untrusted_data_read: bool = True
    args: dict[str, Any] = Field(default_factory=dict)


class ToolGateCheckIn(BaseModel):
    task_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    call_id: str | None = None


class _NobodyToApprove(Exception):
    """Undoes the request, so that asking again works once somebody holds the role."""
