from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from session_svc.approvals.tool_approvals.defaults import ApprovalMode


class ToolApprovalSetIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    mode: ApprovalMode
    reason: str = Field(default="", max_length=400)


class ToolApprovalBatchItem(BaseModel):
    tool: str = Field(min_length=3, max_length=120)
    mode: Literal["required", "none", "default"]
    reason: str = Field(default="", max_length=400)


class ToolApprovalBatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    changes: list[ToolApprovalBatchItem] = Field(min_length=1, max_length=100)
