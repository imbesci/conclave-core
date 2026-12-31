from __future__ import annotations

from typing import Any, Literal

from conclave_service import require_caller_roles
from pydantic import BaseModel, Field

from session_svc.approvals.stage_approval import CancelRequestIn, NotifyReminderIn
from session_svc.calculators.house import figures
from session_svc.calculators.library import text_cleaning

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


class LibraryCalculatorCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, max_length=48)
    title: str | None = Field(default=None, max_length=160)
    description: str = Field(default="", max_length=1000)
    when_to_use: str = Field(default="", max_length=400)
    category: str = Field(default="Custom", max_length=60)
    tags: list[str] = Field(default_factory=list, max_length=12)
    document: dict[str, Any] | None = None
    from_calc_id: str | None = Field(default=None, max_length=120)
    from_scenario_id: str | None = Field(default=None, max_length=120)
    test_cases: list[dict[str, Any]] = Field(default_factory=list, max_length=text_cleaning.MAX_TEST_CASES)
    change_note: str = Field(default="Initial version", max_length=500)
    agent_discoverable: bool = False


class LibraryCalculatorPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, max_length=48)
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    when_to_use: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=60)
    tags: list[str] | None = Field(default=None, max_length=12)
    agent_discoverable: bool | None = None
    required_for: list[str] | None = Field(default=None, max_length=figures.MAX_FIGURES)
    status: Literal["active", "deprecated", "archived"] | None = None


class LibraryCalculatorVersionIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    document: dict[str, Any]
    test_cases: list[dict[str, Any]] | None = Field(default=None, max_length=text_cleaning.MAX_TEST_CASES)
    change_note: str = Field(default="", max_length=500)
    slug: str | None = Field(default=None, max_length=48)
    when_to_use: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=60)
    tags: list[str] | None = Field(default=None, max_length=12)
    agent_discoverable: bool | None = None


class CalculatorValidateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    document: dict[str, Any]
    test_cases: list[dict[str, Any]] = Field(default_factory=list, max_length=text_cleaning.MAX_TEST_CASES)


class CalculatorInstantiateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    space_id: str = Field(min_length=1, max_length=120)
    title: str | None = Field(default=None, max_length=160)
    post_message: bool = True


class PromotionCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    request_kind: Literal["publish", "update", "enable_discovery"] = "publish"
    target_scope: Literal["space", "group", "division", "global"]
    target_space_id: str | None = Field(default=None, max_length=120)
    target_group_id: str | None = Field(default=None, max_length=120)
    target_division_id: str | None = Field(default=None, max_length=120)
    target_slug: str | None = Field(default=None, max_length=48)
    target_calc_id: str | None = Field(default=None, max_length=120)
    desired_agent_discoverable: bool = False
    desired_required_for: list[str] | None = Field(default=None, max_length=figures.MAX_FIGURES)
    when_to_use: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=60)
    tags: list[str] | None = Field(default=None, max_length=12)
    rationale: str = Field(default="", max_length=1000)


class PromotionDecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reason: str = Field(default="", max_length=1000)
    reviewed_sha256: str | None = Field(default=None, max_length=128)


PromotionCancelIn = CancelRequestIn


PromotionNotifyIn = NotifyReminderIn


class ApprovalPolicyStageIn(BaseModel):
    kind: Literal["role", "permission", "group", "user", "room_peer"]
    id: str = ""
    label: str = ""


class ApprovalPolicyPutIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    division_id: str | None = Field(default=None, max_length=120)
    stages: list[ApprovalPolicyStageIn] = Field(min_length=1, max_length=4)
    allow_self_approve: bool = False
    reminder_hours: int = Field(default=24, ge=1, le=720)
    ttl_hours: int = Field(default=168, ge=1, le=2160)


class AgentScenarioListIn(BaseModel):
    query: str = Field(default="", max_length=200)
    scope: Literal["all", "personal", "space", "group", "division", "global", "room"] = "all"
    include_room: bool = True


class AgentScenarioBatchItem(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    inputs: dict[str, Any] = Field(default_factory=dict)


class AgentScenarioRunIn(BaseModel):
    slug: str | None = Field(default=None, max_length=48)
    calc_id: str | None = Field(default=None, max_length=120)
    scenario_id: str | None = Field(default=None, max_length=120)
    inputs: dict[str, Any] = Field(default_factory=dict)
    batch: list[AgentScenarioBatchItem] | None = Field(default=None, max_length=text_cleaning.MAX_BATCH_RUNS)
    sources: dict[str, dict[str, Any]] = Field(default_factory=dict)
    include_working: bool = False


class AnswerCheckIn(BaseModel):
    text: str = Field(max_length=400_000)
