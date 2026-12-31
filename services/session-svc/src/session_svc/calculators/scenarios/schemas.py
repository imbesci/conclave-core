from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from session_svc.files.stored_files import StoredFile


class HumanScenarioCreateIn(BaseModel):
    created_by: str = Field(min_length=1, max_length=120)
    template_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=160)
    document: dict[str, Any] | None = None
    post_message: bool = True


class HumanScenarioVersionIn(BaseModel):
    saved_by: str = Field(min_length=1, max_length=120)
    document: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    defaults: dict[str, Any] | None = None
    cases: list[dict[str, Any]] | None = None
    note: str = Field(default="", max_length=500)
    post_message: bool = False
    base_version: int | None = Field(default=None, ge=1)
    overwrite_newer: bool = False


class WorkbookPlanIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    values: dict[str, Any] = Field(default_factory=dict)


class ExportExcelIn(BaseModel):
    saved_by: str = Field(min_length=1, max_length=120)
    file: StoredFile
    note: str = Field(default="", max_length=500)
    post_message: bool = True
    export_id: str | None = Field(default=None, max_length=64)


class AgentScenarioCreateIn(BaseModel):
    document: dict[str, Any] | None = None
    from_slug: str | None = Field(default=None, max_length=48)
    from_calc_id: str | None = Field(default=None, max_length=120)
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    defaults: dict[str, Any] | None = None
    cases: list[dict[str, Any]] | None = None
    note: str = Field(default="", max_length=500)


class AgentScenarioUpdateIn(BaseModel):
    document: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    periods: Any = None
    inputs: list[dict[str, Any]] | None = None
    tables: list[dict[str, Any]] | None = None
    formulas: list[dict[str, Any]] | None = None
    outputs: list[Any] | None = None
    sensitivity: dict[str, Any] | None = None
    charts: list[dict[str, Any]] | None = None
    cases: list[dict[str, Any]] | None = None
    add_cases: list[dict[str, Any]] | None = None
    note: str = Field(default="", max_length=500)
