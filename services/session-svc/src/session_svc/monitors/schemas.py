from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.monitors import event_triggers  # noqa: F401
from session_svc.monitors.checks.lifecycle import link_to
from session_svc.monitors.definition import MonitorIn
from session_svc.monitors.rules.conditions import describe
from session_svc.monitors.schedule import checks_per_month, describe_schedule


class CreateIn(MonitorIn):
    created_by: str = Field(min_length=1, max_length=120)
    draft_id: str | None = Field(default=None, max_length=80)
    message_id: str | None = Field(default=None, max_length=80)


class EditIn(MonitorIn):
    actor: str = Field(min_length=1, max_length=120)
    restart: bool = Field(default=False, description="Compare 'since the start' with values from now on")


class ActIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)


class DraftIn(BaseModel):
    requested_by: str = Field(min_length=1, max_length=120)
    request: str = Field(default="", max_length=1000)
    message_id: str | None = Field(default=None, max_length=80)


class AgentReading(BaseModel):
    subject: str = Field(max_length=120)
    figure: str = Field(max_length=120)
    value: str = Field(max_length=200)
    unit: str = Field(default="", max_length=20)
    as_of: str = Field(default="", max_length=60)
    server: Literal["store1", "docs", "room_files", "crm"]
    source_id: str = Field(default="", max_length=300)
    field: str = Field(default="", max_length=80)
    group: str = Field(default="", max_length=120)
    quote: str = Field(default="", max_length=600)


class AgentCreateIn(MonitorIn):
    readings: list[AgentReading] = Field(default_factory=list, max_length=40)
    call_id: str | None = Field(default=None, max_length=200)


def _announce(m: dict) -> dict[str, Any]:
    names = {f["id"]: f["name"] for f in m["figures"]}
    return {
        "monitor_id": m["monitor_id"],
        "name": m["name"],
        "state": m["state"],
        "link": link_to(m["monitor_id"]),
        "conditions": [describe(c, names.get(c.get("figure") or "", "")) for c in m["conditions"]],
        "schedule": describe_schedule(m["schedule"]),
        "checks_per_month": checks_per_month(m["schedule"]),
    }
