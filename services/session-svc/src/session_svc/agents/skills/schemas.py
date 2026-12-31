from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class SkillParamDef(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    label: str = Field(min_length=1, max_length=80)
    type: Literal["text", "number", "select"] = "text"
    required: bool = False
    placeholder: str = Field(default="", max_length=120)
    default: str = Field(default="", max_length=240)
    options: list[str] = Field(default_factory=list, max_length=20)


class SkillCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=2, max_length=48)
    scope: Literal["global", "division", "personal"] = "personal"
    division_id: str | None = Field(default=None, max_length=80)
    kind: Literal["skill", "template"] = "skill"
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=400)
    instructions: str = Field(min_length=1, max_length=16_000)
    parameters: list[SkillParamDef] = Field(default_factory=list, max_length=12)
    preferred_role: Literal["lead", "analyst", "researcher", "reviewer"] = "lead"
    tags: list[str] = Field(default_factory=list, max_length=12)
    enabled: bool = True


class SkillPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    instructions: str | None = Field(default=None, min_length=1, max_length=16_000)
    parameters: list[SkillParamDef] | None = Field(default=None, max_length=12)
    preferred_role: Literal["lead", "analyst", "researcher", "reviewer"] | None = None
    kind: Literal["skill", "template"] | None = None
    tags: list[str] | None = Field(default=None, max_length=12)
    enabled: bool | None = None


class SkillRenderIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    space_id: str | None = Field(default=None, max_length=120)
    values: dict[str, str] = Field(default_factory=dict)
    extra_note: str = Field(default="", max_length=4000)


class SkillResolveIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=1, max_length=64)


class TaskSkillLoadIn(BaseModel):
    slug: str | None = Field(default=None, max_length=48)
    skill_id: str | None = Field(default=None, max_length=120)
