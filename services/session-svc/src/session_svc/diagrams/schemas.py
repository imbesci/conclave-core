from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from session_svc.diagrams.live_editing.pointers import MAX_POINTER_COORD


class PointerIn(BaseModel):
    x: float
    y: float
    tool: Literal["pointer", "laser"] = "pointer"

    @field_validator("x", "y", mode="before")
    @classmethod
    def _validate_coord(cls, v: Any) -> float:
        if isinstance(v, bool) or v is None:
            raise ValueError("pointer coordinate must be a finite number")
        try:
            f = float(v)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("pointer coordinate must be a finite number") from exc
        if not math.isfinite(f) or abs(f) > MAX_POINTER_COORD:
            raise ValueError(
                f"pointer coordinate must be finite within [-{int(MAX_POINTER_COORD)}, {int(MAX_POINTER_COORD)}]"
            )
        return round(f, 2)


class HumanDiagramCreateIn(BaseModel):
    created_by: str = Field(min_length=1, max_length=120)
    template_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    document: dict[str, Any] | None = None
    post_message: bool = True


class HumanDiagramVersionIn(BaseModel):
    saved_by: str = Field(min_length=1, max_length=120)
    document: dict[str, Any] | None = None
    elements: list[dict[str, Any]] | None = None
    app_state: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    note: str = Field(default="", max_length=500)
    post_message: bool = False
    base_version: int | None = Field(default=None, ge=1)
    overwrite_newer: bool = False
    restore_version: bool = False
    sender_client_id: str | None = Field(default=None, max_length=64)


class LiveDiagramOpIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    client_id: str = Field(min_length=1, max_length=64)
    op: Literal["join", "leave", "cursor", "elements"]
    elements: list[dict[str, Any]] | None = None
    pointer: PointerIn | None = None
    button: Literal["up", "down"] | None = None
    selectedElementIds: dict[str, bool] | None = None


class AgentDiagramCreateIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=1000)
    layout: str = Field(default="lr", max_length=16)
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)
    elements: list[dict[str, Any]] = Field(default_factory=list)
    note: str = Field(default="", max_length=500)


class AgentDiagramUpdateIn(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    add_nodes: list[dict[str, Any]] | None = None
    update_nodes: list[dict[str, Any]] | None = None
    remove_ids: list[str] | None = None
    add_edges: list[dict[str, Any]] | None = None
    update_edges: list[dict[str, Any]] | None = None
    elements: list[dict[str, Any]] | None = None
    merge_live: bool = True
    expected_version: int | None = Field(default=None, ge=1)
    note: str = Field(default="", max_length=500)
