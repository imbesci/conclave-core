from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from session_svc.approvals.stage_approval import CancelRequestIn, NotifyReminderIn

RequestStatus = Literal["pending", "approved", "scheduled", "applied", "declined", "expired", "cancelled"]


class FeatureSettingsIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    private_room_policy: Literal["acting_user", "intersection"]


class TargetSpecIn(BaseModel):
    kind: Literal["owner", "role", "permission", "group", "user"]
    id: str = ""
    label: str = ""


class ApprovalPolicySpecIn(BaseModel):
    enable_stages: list[TargetSpecIn] = Field(default_factory=list, max_length=4)
    disable_requires_approval: bool = False
    allow_owner_self_approve: bool = True
    reminder_hours: int = Field(default=24, ge=1, le=720)
    ttl_hours: int = Field(default=168, ge=1, le=2160)


class FeatureGovernanceIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    owners: list[TargetSpecIn] | None = None
    approval_policy: ApprovalPolicySpecIn | None = None
    private_room_policy: Literal["acting_user", "intersection", "inherit"] | None = None


class FeatureKillIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    killed: bool = True
    reason: str = Field(default="", max_length=500)


class FeatureRequestIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    feature_key: str = Field(min_length=1, max_length=120)
    action: Literal["enable", "disable", "lift_kill", "set_rule", "remove_rule"]
    scope_kind: Literal["global", "division", "space", "group", "user"] | None = None
    scope_id: str | None = None
    effect: Literal["allow", "deny"] | None = None
    reason: str = Field(default="", max_length=1000)
    scheduled_for: datetime | None = None
    expires_at: datetime | None = None


class FeatureDecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reason: str = Field(default="", max_length=1000)


FeatureNotifyIn = NotifyReminderIn


FeatureCancelIn = CancelRequestIn
