from __future__ import annotations

import logging
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

log = logging.getLogger("conclave.workflows")


_STATE_KEY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,119}$")


MAX_STATE_VALUE_BYTES = 65_536


MAX_STATE_KEYS_PER_WORKFLOW = 100


MAX_MANUAL_RUNS_PER_HOUR = 30


class TriggerSpecIn(BaseModel):
    kind: Literal["cron", "event", "manual"]
    cron_expr: str | None = None
    timezone: str = "America/New_York"
    event_pattern: str = Field(default="", max_length=200)
    source_filter: str = Field(default="", max_length=64)
    match_rules: dict[str, Any] = Field(default_factory=dict)
    debounce_seconds: int = Field(default=0, ge=0, le=3600)
    max_runs_per_hour: int = Field(default=12, ge=1, le=120)
    concurrency_mode: Literal["coalesce", "queue", "drop"] = "coalesce"
    enabled: bool = True


class WorkflowIn(BaseModel):
    actor: str
    slug: str | None = None
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=600)
    scope: Literal["template", "user", "space", "division"] = "user"
    division_id: str | None = None
    space_id: str | None = None
    instructions: str = Field(default="", max_length=16_000)
    allowed_tools: list[str] = Field(default_factory=list, max_length=100)
    write_policy: Literal["read_only", "propose_writes", "auto_internal"] = "propose_writes"
    approver_mode: Literal["owner", "division_admin", "space_member"] | None = None
    output_mode: Literal["room", "inbox", "digest"] = "room"
    model_id: str = Field(default="", max_length=200)
    thinking_level: Literal["", "off", "minimal", "low", "medium", "high", "xhigh", "max"] = ""
    token_budget: int | None = Field(default=None, ge=1000, le=5_000_000)
    enabled: bool = True
    triggers: list[TriggerSpecIn] = Field(default_factory=list, max_length=12)


class WorkflowPatchIn(BaseModel):
    actor: str
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=600)
    instructions: str | None = Field(default=None, max_length=16_000)
    allowed_tools: list[str] | None = Field(default=None, max_length=100)
    write_policy: Literal["read_only", "propose_writes", "auto_internal"] | None = None
    approver_mode: Literal["owner", "division_admin", "space_member"] | None = None
    output_mode: Literal["room", "inbox", "digest"] | None = None
    model_id: str | None = Field(default=None, max_length=200)
    thinking_level: Literal["", "off", "minimal", "low", "medium", "high", "xhigh", "max"] | None = None
    token_budget: int | None = Field(default=None, ge=1000, le=5_000_000)
    enabled: bool | None = None
    triggers: list[TriggerSpecIn] | None = Field(default=None, max_length=12)


class WorkflowInstantiateIn(BaseModel):
    actor: str
    scope: Literal["user", "space", "division"] = "user"
    space_id: str | None = None
    division_id: str | None = None
    name: str | None = Field(default=None, min_length=2, max_length=120)
    write_policy: Literal["read_only", "propose_writes", "auto_internal"] | None = None
    approver_mode: Literal["owner", "division_admin", "space_member"] | None = None


class WorkflowRunIn(BaseModel):
    actor: str
    input: str = Field(default="", max_length=4000)


class WorkflowStatePutIn(BaseModel):
    value: Any
