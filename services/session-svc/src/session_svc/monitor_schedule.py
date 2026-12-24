"""When a monitor checks: plain choices ("Every weekday at 8:00") kept as cron, and the next time each one is due.

The division playbooks' cron and time-zone rules apply here too (see ``config_common``). Their schedules are fired by
the agents service; monitors only need the next time, so it is worked out here.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from fastapi import HTTPException
from pydantic import BaseModel, Field

from .config_common import _CRON_BOUNDS, _validate_cron, _validate_timezone

_DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]


class ScheduleIn(BaseModel):
    every: Literal["none", "hour", "day", "weekday", "week", "month"] = "none"
    time: str = Field(default="08:00", pattern=r"^([01]?\d|2[0-3]):[0-5]\d$")
    day: int = Field(default=1, ge=0, le=28, description="week: 0 is Sunday; month: day of the month, 1 to 28")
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


def _values(field: str, lo: int, hi: int) -> set[int]:
    out: set[int] = set()
    for part in field.split(","):
        base, _, step = part.partition("/")
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            a, b = (int(x) for x in base.split("-"))
        else:
            a = int(base)
            b = hi if step else a
        out.update(range(a, b + 1, int(step or 1)))
    return out


def next_fire(cron: str, timezone: str, after: datetime) -> datetime | None:
    """The first time after ``after`` that the expression is due, in that time zone, as UTC.

    A time that a clock change skips is due an hour later that day; one that happens twice is due the first time only.
    """
    fields = cron.split()
    minutes, hours, days, months, weekdays = (_values(f, *b) for f, b in zip(fields, _CRON_BOUNDS, strict=True))
    weekdays = {d % 7 for d in weekdays}
    either = fields[2] != "*" and fields[4] != "*"  # cron: with both given, either one matching is enough
    tz = ZoneInfo(timezone)
    start = after.astimezone(tz).date()
    for n in range(366 * 4 + 2):
        day = start + timedelta(days=n)
        if day.month not in months:
            continue
        by_date, by_week = day.day in days, (day.isoweekday() % 7) in weekdays
        if not ((by_date or by_week) if either else (by_date and by_week)):
            continue
        for h in sorted(hours):
            for m in sorted(minutes):
                at = datetime.combine(day, time(h, m), tzinfo=tz).astimezone(UTC)
                if at > after:
                    return at
    return None


def next_check(schedule: dict[str, Any], after: datetime | None = None) -> datetime | None:
    if not schedule.get("cron"):
        return None
    return next_fire(schedule["cron"], schedule["timezone"], after or datetime.now(UTC))


def checks_per_month(schedule: dict[str, Any]) -> int:
    """About how many timed checks a month makes, averaged over a year."""
    return {"none": 0, "hour": 239, "day": 30, "weekday": 22, "week": 4, "month": 1}[schedule.get("every", "none")]
