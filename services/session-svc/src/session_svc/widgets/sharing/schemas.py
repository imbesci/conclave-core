from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from session_svc.pages.schemas import ShareIn

APPROVE_STAGE = {"kind": "permission", "id": "widgets.approve", "label": "Widget approver"}


NOT_FOUND = "this isn't shared with you any more"


OWN = "somebody else has to check your own widget"


BLOCK_NAMES = {
    "number": "Number",
    "table": "Table",
    "bar": "Bar chart",
    "line": "Line chart",
    "donut": "Donut chart",
}


class WidgetShareIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    kind: Literal["layout", "connected"]
    targets: list[str] = Field(min_length=1, max_length=20)
    reason: str = Field(default="", max_length=500)

    _clean = field_validator("targets")(ShareIn._clean.__func__)


class DecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reviewed_sha256: str = Field(default="", max_length=80)
    reason: str = Field(default="", max_length=500)


class ActorIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
