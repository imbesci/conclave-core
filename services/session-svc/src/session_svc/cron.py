"""Single cron validation, field expansion, and next-fire / window evaluator for session-svc."""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import HTTPException

CRON_BOUNDS: tuple[tuple[int, int], ...] = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def validate_cron_field(field: str, lo: int, hi: int) -> bool:
    if not field:
        return False
    for part in field.split(","):
        if not part:
            return False
        step_split = part.split("/")
        if len(step_split) > 2:
            return False
        base = step_split[0]
        if len(step_split) == 2:
            if not step_split[1].isdigit():
                return False
            step = int(step_split[1])
            if step < 1 or step > (hi - lo + 1):
                return False
        if base == "*":
            continue
        if "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not (bounds[0].isdigit() and bounds[1].isdigit()):
                return False
            a, b = int(bounds[0]), int(bounds[1])
            if a < lo or b > hi or a > b:
                return False
        else:
            if not base.isdigit():
                return False
            v = int(base)
            if v < lo or v > hi:
                return False
    return True


def validate_cron(expr: str | None) -> None:
    if expr is None:
        return
    parts = expr.strip().split()
    if len(parts) != 5 or any(
        not validate_cron_field(f, lo, hi) for f, (lo, hi) in zip(parts, CRON_BOUNDS, strict=True)
    ):
        raise HTTPException(400, "schedule_cron must be a valid 5-field cron expression")
    if parts[0] == "*" and parts[1] == "*":
        raise HTTPException(400, "schedule_cron cannot run every minute; specify a minute or step (e.g. */5)")


def validate_timezone(tz: str) -> str:
    cleaned = tz.strip() or "America/New_York"
    try:
        ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise HTTPException(400, f"unknown timezone {cleaned!r}") from exc
    return cleaned


def expand_cron_field(field: str, lo: int, hi: int, *, is_dow: bool = False) -> set[int]:
    vals: set[int] = set()
    for part in field.split(","):
        base, _, step_s = part.partition("/")
        step = int(step_s or 1)
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            a, b = (int(x) for x in base.split("-", 1))
        else:
            a = int(base)
            b = hi if step_s else a
        for v in range(a, b + 1, step):
            vals.add(0 if (is_dow and v == 7) else v)
    return vals


def _parse_five(expr: str) -> tuple[list[int], list[int], set[int], set[int], set[int], bool]:
    parts = expr.strip().split()
    if len(parts) != 5:
        raise ValueError(f"invalid cron expression: {expr!r}")
    minutes = sorted(expand_cron_field(parts[0], 0, 59))
    hours = sorted(expand_cron_field(parts[1], 0, 23))
    days = expand_cron_field(parts[2], 1, 31)
    months = expand_cron_field(parts[3], 1, 12)
    weekdays = expand_cron_field(parts[4], 0, 7, is_dow=True)
    either = parts[2] != "*" and parts[4] != "*"
    return minutes, hours, days, months, weekdays, either


def next_cron_time(
    expr: str,
    tz_name: str = "America/New_York",
    *,
    after: datetime | None = None,
    max_days: int = 366 * 4 + 2,
    raise_if_none: bool = True,
) -> datetime | None:
    """Compute the next UTC datetime strictly after ``after`` matching a 5-field cron expression.

    Daylight-saving transitions: ``datetime.combine(..., tzinfo=tz)`` uses ``fold=0`` (first occurrence on fall-back),
    so comparing ``at > ref`` in UTC avoids firing twice during an ambiguous fall-back hour or returning a past time.
    """
    minutes, hours, days, months, weekdays, either = _parse_five(expr)
    tz = ZoneInfo(tz_name or "America/New_York")
    ref = after or datetime.now(UTC)
    start_date = ref.astimezone(tz).date()
    for n in range(max_days):
        day = start_date + timedelta(days=n)
        if day.month not in months:
            continue
        by_date, by_week = day.day in days, (day.isoweekday() % 7) in weekdays
        if not ((by_date or by_week) if either else (by_date and by_week)):
            continue
        for h in hours:
            for m in minutes:
                at = datetime.combine(day, time(h, m), tzinfo=tz).astimezone(UTC)
                if at > ref:
                    return at
    if raise_if_none:
        raise ValueError(f"cron expression {expr!r} has no firing time within {max_days} days")
    return None


def cron_times(expr: str, tz: ZoneInfo, start: datetime, end: datetime, limit: int = 24) -> list[datetime]:
    """All firing instants of a 5-field cron expression in ``[start, end)`` in ``tz``."""
    minutes, hours, days, months, weekdays, either = _parse_five(expr)
    out: list[datetime] = []
    day = start.astimezone(tz).date()
    end_date = end.astimezone(tz).date()
    while day <= end_date and len(out) < limit:
        by_date, by_week = day.day in days, (day.isoweekday() % 7) in weekdays
        if ((by_date or by_week) if either else (by_date and by_week)) and day.month in months:
            for h in hours:
                for m in minutes:
                    at = datetime.combine(day, time(h, m), tzinfo=tz)
                    if start <= at < end:
                        out.append(at)
        day += timedelta(days=1)
    return out[:limit]
