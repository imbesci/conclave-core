from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.agents.model_pool import EnabledModelIn

_MODEL_SETTINGS = frozenset(
    {
        "model_provider",
        "lead_model",
        "specialist_model",
        "max_task_runtime_seconds",
        "max_concurrent_tasks_per_room",
        "verification_floor",
        "system_prompts",
        "model_pools",
        "max_subagent_turns",
        "max_concurrent_subagents",
        "lead_thinking_level",
        "subagent_thinking_level",
    }
)


_SAFETY_SETTINGS = frozenset(
    {"actions_frozen", "disabled_servers", "disabled_tools", "export_deny_regex", "default_label_mode"}
)


ThinkingLevel = Literal["off", "minimal", "low", "medium", "high", "xhigh", "max"]


class PlatformConfigIn(BaseModel):
    actor: str
    reason: str = Field(min_length=3, max_length=500)
    model_provider: Literal["", "scripted", "bedrock", "openrouter"] | None = None
    lead_model: str | None = None
    specialist_model: str | None = None
    default_label_mode: Literal["per_person", "strict"] | None = None
    max_task_runtime_seconds: int | None = Field(default=None, ge=30, le=14400)
    max_concurrent_tasks_per_room: int | None = Field(default=None, ge=1, le=50)
    actions_frozen: bool | None = None
    disabled_servers: list[str] | None = None
    disabled_tools: list[str] | None = None
    export_deny_regex: str | None = None
    verification_floor: Literal["off", "on", "required"] | None = None
    system_prompts: dict[str, str] | None = None
    model_pools: dict[Literal["openrouter", "bedrock"], list[EnabledModelIn]] | None = None
    max_subagent_turns: int | None = Field(default=None, ge=5, le=80)
    max_concurrent_subagents: int | None = Field(default=None, ge=1, le=10)
    lead_thinking_level: ThinkingLevel | None = None
    subagent_thinking_level: ThinkingLevel | None = None
    unrestricted_sensitivity_labels: list[str] | None = Field(default=None, max_length=100)
    base_version: int | None = None


class ConnectorIn(BaseModel):
    actor: str
    server_id: str
    display_name: str
    url: str = ""
    description: str = Field(default="", max_length=500)
    instructions: str = Field(default="", max_length=4000)
    access_mode: Literal["read_only", "read_write"] = "read_only"
    auth_type: Literal["broker_jwt", "bearer_secret", "user_oauth", "none"] | None = None
    oauth_config: dict[str, Any] = Field(default_factory=dict)
    allow_shared_room_reads: bool = False
    label_groups: list[str] | None = Field(default=None, max_length=50)
    is_public_data: bool | None = None
    read_only_tools: list[str] | None = Field(default=None, max_length=200)
    enabled: bool = True
    rollout_scope: Literal["global", "divisions", "spaces"] = "global"
    allowed_divisions: list[str] = Field(default_factory=list)
    allowed_spaces: list[str] = Field(default_factory=list)
    replay_safe_tools: list[str] = Field(default_factory=list)
    timeout_seconds: int = Field(default=30, ge=1, le=900)


class ConnectorRefreshIn(BaseModel):
    actor: str
