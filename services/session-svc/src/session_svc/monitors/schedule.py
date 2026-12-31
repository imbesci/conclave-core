"""When a monitor checks: plain choices ("Every weekday at 8:00") kept as cron, and the next time each one is due.

The division playbooks' cron and time-zone rules apply here too (see ``automation.cron``). Their schedules are fired by
the agents service; monitors only need the next time, so it is worked out here.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

from session_svc.automation.cron import next_cron_time
from session_svc.automation.cron import validate_cron as _validate_cron
from session_svc.automation.cron import validate_timezone as _validate_timezone

_DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]


class ScheduleIn(BaseModel):
    every: Literal["none", "hour", "day", "weekday", "week", "month"] = "none"
    time: str = Field(default="08:00", pattern=r"^([01]?\d|2[0-3]):[0-5]\d$")
    day: int = Field(
        default=1, ge=0, le=28, description="week: 0 is Sunday; month: day of the month, 1 to 28"
    )
    timezone: str = Field(default="America/New_York", max_length=64)


def clean_schedule(s: ScheduleIn) -> dict[str, Any]:
    """The schedule as stored, with its cron expression."""
    tz = _validate_timezone(s.timezone)
    if s.every == "none":
        return {"every": "none", "timezone": tz}
    hour, minute = (int(x) for x in s.time.split(":"))
    if s.every == "week" and s.day > 6:
        raise HTTPException(400, "pick a day of the week")
    if s.every == "month" and s.day < 1:
        raise HTTPException(400, "pick a day of the month from 1 to 28")
    cron = {
        "hour": "0 8-18 * * 1-5",
        "day": f"{minute} {hour} * * *",
        "weekday": f"{minute} {hour} * * 1-5",
        "week": f"{minute} {hour} * * {s.day}",
        "month": f"{minute} {hour} {s.day} * *",
    }[s.every]
    _validate_cron(cron)
    return {"every": s.every, "time": f"{hour:02d}:{minute:02d}", "day": s.day, "timezone": tz, "cron": cron}


def describe_schedule(schedule: dict[str, Any]) -> str:
    every = schedule.get("every", "none")
    if every == "none":
        return ""
    at = f"{int(schedule['time'][:2])}:{schedule['time'][3:]}"
    day = schedule.get("day", 1)
    return {
        "hour": "Every hour on weekdays, 8:00 to 18:00",
        "day": f"Every day at {at}",
        "weekday": f"Every weekday at {at}",
        "week": f"Every {_DAYS[day % 7]} at {at}",
        "month": f"On day {day} of each month at {at}",
    }[every]


def next_fire(cron: str, timezone: str, after: datetime) -> datetime | None:
    """The first time after ``after`` that the expression is due, in that time zone, as UTC."""
    return next_cron_time(cron, timezone, after=after, raise_if_none=False)


def next_check(schedule: dict[str, Any], after: datetime | None = None) -> datetime | None:
    if not schedule.get("cron"):
        return None
    return next_fire(schedule["cron"], schedule["timezone"], after or datetime.now(UTC))


def checks_per_month(schedule: dict[str, Any]) -> int:
    """About how many timed checks a month makes, averaged over a year."""
    return {"none": 0, "hour": 239, "day": 30, "weekday": 22, "week": 4, "month": 1}[
        schedule.get("every", "none")
    ]
