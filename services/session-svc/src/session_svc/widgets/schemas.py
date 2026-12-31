from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from session_svc.widgets.spec import MAX_WIDGETS, WidgetSpec

RefreshMinutes = Literal[15, 60, 1440]


def _title(v: str) -> str:
    v = " ".join(v.replace("\x00", "").split())
    if not v:
        raise ValueError("give the widget a name")
    return v


class WidgetIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=80)
    spec: WidgetSpec
    size: Literal["s", "m", "l"] = "m"
    refresh_minutes: RefreshMinutes = 15

    _clean = field_validator("title")(_title)


class WidgetPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str | None = Field(default=None, min_length=1, max_length=80)
    spec: WidgetSpec | None = None
    size: Literal["s", "m", "l"] | None = None
    refresh_minutes: RefreshMinutes | None = None

    @field_validator("title")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return None if v is None else _title(v)


class OrderIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    widget_ids: list[str] = Field(max_length=MAX_WIDGETS)


class ReadsIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    widget_ids: list[str] | None = Field(default=None, max_length=MAX_WIDGETS)
    force: bool = False
    preview: WidgetSpec | None = None


class ReadResult(BaseModel):
    key: str = Field(min_length=1, max_length=120)
    rows: list[dict[str, Any]] | None = Field(default=None, max_length=5000)
    label_ids: list[int] = Field(default_factory=list, max_length=2000)
    error: str | None = Field(default=None, max_length=1000)
    denied: bool = False


class ReadsDoneIn(BaseModel):
    results: list[ReadResult] = Field(max_length=MAX_WIDGETS)
