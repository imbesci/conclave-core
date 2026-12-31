from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.agents.skills.schemas import SkillParamDef
from session_svc.automation.workflows.schemas import TriggerSpecIn
from session_svc.grids.questions.rules import Question
from session_svc.grids.reading import MAX_COLUMNS


class ListRoomsIn(BaseModel):
    query: str = Field(default="", max_length=120)
    kind: Literal["all", "personal", "private", "division"] = "all"
    include_archived: bool = False
    limit: int = Field(default=30, ge=1, le=100)


class ListPeopleIn(BaseModel):
    query: str = Field(default="", max_length=120)
    in_this_room: bool = False
    limit: int = Field(default=30, ge=1, le=100)


class ListGroupsIn(BaseModel):
    query: str = Field(default="", max_length=120)
    limit: int = Field(default=50, ge=1, le=100)


class ReadItemIn(BaseModel):
    kind: Literal[
        "message", "answer", "file", "artifact", "note", "memory", "grid", "scenario", "calculator", "diagram"
    ]
    item_id: str = Field(min_length=1, max_length=160)
    from_section: int = Field(default=0, ge=0, le=1000)


class CheckInviteToolIn(BaseModel):
    candidate: str = Field(min_length=1, max_length=120)
    room: str = Field(default="", max_length=300)


class HistoryReadIn(BaseModel):
    before_message_id: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=20, ge=1, le=50)
    query: str = Field(default="", max_length=200)


class QuestionSetSaveIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=400)
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)


class SavePersonalCalcIn(BaseModel):
    scenario_id: str | None = Field(default=None, max_length=120)
    document: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=500)
    when_to_use: str = Field(default="", max_length=400)
    category: str = Field(default="Custom", max_length=60)
    tags: list[str] = Field(default_factory=list, max_length=12)
    slug: str | None = Field(default=None, max_length=64)


class WorkflowUpdateDraftIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=600)
    instructions: str | None = Field(default=None, min_length=1, max_length=16_000)
    allowed_tools: list[str] | None = Field(default=None, max_length=100)
    write_policy: Literal["read_only", "propose_writes", "auto_internal"] | None = None
    output_mode: Literal["room", "inbox", "digest"] | None = None
    triggers: list[TriggerSpecIn] | None = Field(default=None, max_length=12)


class WorkflowInstantiateToolIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)


class SkillUpdateDraftIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    instructions: str | None = Field(default=None, min_length=1, max_length=16_000)
    inputs: list[SkillParamDef] | None = Field(default=None, max_length=12)


class PlaybookDiffIn(BaseModel):
    left_run_id: str | None = Field(default=None, max_length=120)
    right_run_id: str | None = Field(default=None, max_length=120)


class CompareFilesIn(BaseModel):
    left_artifact_id: str = Field(min_length=1, max_length=120)
    right_artifact_id: str = Field(min_length=1, max_length=120)


class VerificationStatusIn(BaseModel):
    message_id: str = Field(min_length=1, max_length=120)


class WorkbookCheckToolIn(BaseModel):
    artifact_id: str = Field(min_length=1, max_length=120)


class SignoffStatusIn(BaseModel):
    subject_kind: Literal["message", "artifact"]
    subject_id: str = Field(min_length=1, max_length=120)


class FileSourceBrowseIn(BaseModel):
    at: str = Field(default="", max_length=400)
    query: str = Field(default="", max_length=200)
    more: str = Field(default="", max_length=400)


class DigestListIn(BaseModel):
    min_score: int | None = Field(default=None, ge=0, le=100)
    status: Literal["active", "saved", "dismissed", "acted", "all"] = "active"
    limit: int = Field(default=25, ge=1, le=50)


class AdminSimulateApprovalIn(BaseModel):
    space_id: str = Field(min_length=1, max_length=120)
    tool: str = Field(min_length=3, max_length=120)
    label_ids: list[int] = Field(default_factory=list, max_length=50)
    untrusted_data_read: bool = True
    args: dict[str, Any] = Field(default_factory=dict)


class AdminSpendIn(BaseModel):
    month: str | None = Field(default=None, max_length=10)


class ComplianceAuditSearchIn(BaseModel):
    kind: Literal["events", "token_mints", "entitlements"] = "events"
    stream: str | None = Field(default=None, max_length=64)
    record_id: str | None = Field(default=None, max_length=160)
    task_id: str | None = Field(default=None, max_length=120)
    decision: Literal["all", "allowed", "denied"] = "all"
    limit: int = Field(default=40, ge=1, le=100)


class ComplianceLineageIn(BaseModel):
    source_ref: str | None = Field(default=None, max_length=200)
    task_id: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=40, ge=1, le=100)
