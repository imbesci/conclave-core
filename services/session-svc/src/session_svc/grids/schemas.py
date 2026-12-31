from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from session_svc.grids.questions.rules import Question
from session_svc.grids.reading import MAX_COLUMNS, MAX_ROWS

MAX_GRIDS_LISTED = 60


NEWEST_FIRST = 10


class GridIn(BaseModel):
    created_by: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=160)
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)
    from_set_ids: list[str] = Field(default_factory=list, max_length=10)
    artifact_ids: list[str] = Field(default_factory=list, max_length=MAX_ROWS)


class GridPatch(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=160)


class RowsIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    artifact_ids: list[str] = Field(min_length=1, max_length=MAX_ROWS)


class ColumnsIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)
    from_set_ids: list[str] = Field(default_factory=list, max_length=10)


class ColumnPatch(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    question: Question


class OrderIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    column_ids: list[str] = Field(min_length=1, max_length=MAX_COLUMNS)


class AskAgainIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    row_ids: list[str] | None = Field(default=None, max_length=MAX_ROWS)
    column_ids: list[str] | None = Field(default=None, max_length=MAX_COLUMNS)
    only: Literal["all", "failed", "flagged", "not_stated"] = "all"
    replace_corrections: bool = False


class StopIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    row_ids: list[str] | None = Field(default=None, max_length=MAX_ROWS)


class SourceIn(BaseModel):
    """The words in the file a person took their correction from."""

    quote: str = Field(min_length=1, max_length=1000)
    page: int | None = Field(default=None, ge=1, le=100_000)


class CorrectIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    action: Literal["correct", "confirm", "withdraw"] = "correct"
    stated: bool = True
    value: str | list[str] = Field(default="", max_length=4000)
    reason: str = Field(default="", max_length=500)
    answer_id: str | None = Field(default=None, max_length=120)
    agent_answer_id: str | None = Field(default=None, max_length=120)
    source: SourceIn | None = None
