from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class SpaceIn(BaseModel):
    kind: Literal["personal", "private", "division"]
    name: str
    created_by: str
    members: list[str] = Field(default_factory=list)
    admission: list[list[str]] = Field(
        default_factory=list, description="division only: alternatives of required groups"
    )
    barriers: list[str] = Field(
        default_factory=list, description="optional declared barrier classes for the space"
    )
    division_id: str | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class SpaceUpdateIn(BaseModel):
    actor: str
    name: str | None = Field(default=None, max_length=120)
    archived: bool | None = None


class SpaceForkIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    up_to_message_id: str = Field(min_length=1, max_length=120)
    name: str | None = Field(default=None, max_length=120)


class MemberIn(BaseModel):
    principal_id: str
    added_by: str


class CheckInviteIn(BaseModel):
    inviter: str
    candidate: str
    existing_members: list[str] = Field(default_factory=list)
    space_id: str | None = None
