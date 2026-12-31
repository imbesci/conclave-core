from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

DEFAULT_TOKEN_BUDGET_PER_TASK = 1_000_000


class DivisionIn(BaseModel):
    division_id: str
    display_name: str
    group_ids: list[str] = Field(default_factory=list)
    enabled_tools: list[str] = Field(default_factory=list)
    label_mode: Literal["per_person", "strict"] | None = None
    token_budget_per_task: int | None = Field(default=None, ge=1000, le=5000000)
    max_concurrent_tasks_per_room: int = Field(default=4, ge=1, le=50)
    allow_cross_division_rooms: bool = True
    actor: str = "system"


class DivisionPatchIn(BaseModel):
    actor: str
    display_name: str | None = None
    group_ids: list[str] | None = None
    enabled_tools: list[str] | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    token_budget_per_task: int | None = Field(default=None, ge=1000, le=5000000)
    max_concurrent_tasks_per_room: int | None = Field(default=None, ge=1, le=50)
    allow_cross_division_rooms: bool | None = None


class DivisionSpaceIn(BaseModel):
    actor: str
    name: str = Field(min_length=1, max_length=120)
    admission: list[list[str]] = Field(min_length=1)
    barriers: list[str] | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class AdmissionEditIn(BaseModel):
    actor: str
    admission: list[list[str]] = Field(min_length=1)
    label_mode: Literal["per_person", "strict"] | None = None


class PlaybookIn(BaseModel):
    actor: str
    division_id: str | None = None
    space_id: str | None = None
    slug: str = Field(min_length=2, max_length=48)
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    prompt_template: str = Field(min_length=3, max_length=8000)
    role: str = "lead"
    steps: list[dict[str, Any]] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    schedule_cron: str | None = None
    schedule_timezone: str = "America/New_York"
    schedule_enabled: bool = False
    diff_threshold_pct: float = Field(default=5.0, ge=0.0, le=100.0)


class PlaybookScheduleToggleIn(BaseModel):
    actor: str
    schedule_enabled: bool
