from __future__ import annotations

from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.files.room_files import active_task
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.widgets.making.field_checks import CantKeep, check_fields, label_of
from session_svc.widgets.schemas import RefreshMinutes, _title
from session_svc.widgets.spec import WidgetQuery, WidgetSpec
from session_svc.widgets.storage import _require


class _Agent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    block: Literal["number", "table", "bar", "line", "donut"] | None = None
    query: WidgetQuery | None = None
    value: str | None = Field(default=None, max_length=48)
    labels: dict[str, str] | None = Field(default=None, max_length=20)
    percent: list[str] | None = Field(default=None, max_length=10)


class AgentWidgetIn(_Agent):
    title: str = Field(min_length=1, max_length=80)
    block: Literal["number", "table", "bar", "line", "donut"]
    query: WidgetQuery
    size: Literal["s", "m", "l"] = "m"
    refresh_minutes: RefreshMinutes = 15

    _clean = field_validator("title")(_title)


class AgentWidgetPatchIn(_Agent):
    title: str | None = Field(default=None, min_length=1, max_length=80)
    size: Literal["s", "m", "l"] | None = None
    refresh_minutes: RefreshMinutes | None = None

    @field_validator("title")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return None if v is None else _title(v)


def _agent_spec(body: _Agent, was: dict[str, Any] | None = None) -> WidgetSpec:
    """What an agent asked for, over what the widget has. A new question leaves nothing of the old one's columns."""
    given = body.model_dump(include={"block", "query", "value", "labels", "percent"}, exclude_none=True)
    kept = {k: v for k, v in (was or {}).items() if k == "block" or not body.query}
    try:
        spec = WidgetSpec.model_validate({**kept, **given, "type": "data"})
        assert spec.query
        check_fields(spec.query)
    except ValidationError as exc:
        raise HTTPException(422, str(exc.errors()[0]["msg"]).removeprefix("Value error, ")) from None
    except CantKeep as exc:
        raise HTTPException(422, str(exc)) from None
    unknown = {*spec.percent} - spec.columns()
    if unknown:
        raise HTTPException(422, f"percent names no such column: {', '.join(sorted(unknown))}")
    return spec.model_copy(
        update={
            "labels": {
                **{c: label_of(spec.query, c) for c in spec.columns() if not c.endswith("_share")},
                **spec.labels,
            }
        }
    )


def _acting(conn, task_id: str, tool: str) -> tuple[dict, dict]:
    task, space, _min, _permitted = active_task(conn, task_id)
    if blocked := check_tool_policy_allowed(conn, task, space, tool):
        raise HTTPException(403, blocked)
    _require(conn, task["requested_by"])
    return task, space


def _labels(conn, task: dict, space: dict, title: str | None, spec: WidgetSpec | None) -> list[int]:
    """What the run has read, which its words may give away. Refused when the person couldn't keep them."""
    texts = [title or "", *((spec.model_dump_json(exclude_none=True),) if spec else ())]
    if hit := _scan_inline_dlp(conn, "\n".join(texts)):
        raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
    return classify_and_check_room_content(
        conn,
        space=space,
        actor=task["requested_by"],
        texts=texts,
        existing_label_ids=_context_label_set(conn, task),
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=False,
    )


def _made(widget_id: str) -> dict[str, Any]:
    return {"widget_id": widget_id, "url": f"/board#{widget_id}"}
