from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from session_svc.widgets.making.field_checks import (
    KIND_NAMES,
    MOST_BARS,
    NAMES,
    CantKeep,
    _date,
    check_fields,
    label_of,
)
from session_svc.widgets.spec import WidgetQuery, WidgetSpec


def _build_draft(evidence: dict[str, Any], asked, notes: list[str]) -> dict[str, Any]:
    percent: list[str] = [f"{s}_share" for s in asked.get("share_of_total", [])]
    ratios = []
    for r in asked.get("ratios", []):
        times = r.get("multiply_by", 1)
        if times not in (1, 100):
            raise CantKeep("It works out a ratio in a way that a widget can't.")
        if times == 100:
            percent.append(r["name"])
            if any(
                h["measure"] in (r["name"], f"{r['name']}_prior", f"{r['name']}_change")
                for h in asked.get("having", [])
            ):
                raise CantKeep("It leaves out results by a percentage, which a widget can't do.")
        ratios.append({k: v for k, v in r.items() if k != "multiply_by"})
    if ratios:
        asked["ratios"] = ratios
    asked["limit"] = min(int(asked.get("limit") or 50), 100)

    if len(asked.get("group_by", [])) > 2:
        raise CantKeep("It splits the figures by more than two things, which doesn't fit on a widget.")
    if (
        len(asked["measures"]) > 6
        or len(asked.get("filters", [])) > 10
        or len(ratios) > 4
        or len(asked.get("having", [])) > 4
    ):
        raise CantKeep("It has more figures or conditions than fit on a widget.")
    try:
        q = WidgetQuery.model_validate(asked)
    except ValidationError:
        raise CantKeep("It asks for something that a widget can't show.") from None
    check_fields(q)
    fields = {m.name: m.field for m in q.measures if m.op == "sum"}
    percent += [
        r.name
        for r in q.ratios
        if (fields.get(r.numerator), fields.get(r.denominator)) == ("exposure", "limit")
    ]

    figures = (
        [r.name for r in q.ratios] + [m.name for m in q.measures] + [f"{s}_share" for s in q.share_of_total]
    )
    value = q.sort_by[0].field if q.sort_by and q.sort_by[0].field in figures else q.measures[0].name
    one = len(figures) == 1
    if q.series_by:
        block, size = ("line", "l") if len(q.group_by) < 2 else ("table", "l")
    elif not q.group_by:
        block, size = ("number", "s") if one or q.ratios else ("table", "m")
        value = figures[0]
    elif one and len(q.group_by) == 1 and not q.compare_days and len(evidence.get("rows") or []) <= MOST_BARS:
        block, size = "bar", "m"
    else:
        block, size = "table", "m"
    labels = {
        name: label_of(q, name) for name in [*(m.name for m in q.measures), *(r.name for r in q.ratios)]
    }
    title = labels.get(value) or label_of(q, value)
    if title == "Records":
        title = KIND_NAMES[q.kind]
    if q.group_by:
        title += " by " + " and ".join(NAMES[g].lower() for g in q.group_by)
    if q.series_by:
        title += " over time"
    spec = WidgetSpec(
        type="data", block=block, query=q, value=value, labels=labels, percent=sorted(set(percent))
    )
    return {
        "title": title[:80],
        "spec": spec.model_dump(exclude_none=True, exclude_defaults=True) | {"type": "data"},
        "size": size,
        "refresh_minutes": 15,
        "notes": notes,
    }


def draft_from(evidence: dict[str, Any], read_at: datetime) -> dict[str, Any]:
    """The widget that asks a warehouse question again. ``notes`` say where it differs from what the answer was about."""
    asked = dict(evidence["query"])
    notes: list[str] = []
    today = read_at.astimezone(UTC).date()
    on = _date(asked.pop("as_of")) if asked.get("as_of") else today
    if on < today:
        notes.append(
            f"The answer was about {on.isoformat()}. This shows the latest figures, and keeps up with them."
        )

    since, until = asked.pop("start_date", None), asked.pop("end_date", None)
    if asked.get("series_by"):
        end = _date(until) if until else today
        asked["last_days"] = min(max((end - _date(since)).days, 1), 1100) if since else 365
        if since and end < today:
            notes.append(
                f"The answer covered {since} to {until}. This covers the same length of time up to today."
            )
        elif not since:
            notes.append("This covers the last year.")
    if earlier := asked.pop("compare_to", None):
        days = (on - _date(earlier)).days
        if days < 1:
            raise CantKeep("It compares with a later day, which a widget can't do.")
        asked["compare_days"] = min(days, 366)
        if days > 366:
            notes.append("This compares with a year earlier, the furthest back a widget goes.")

    return _build_draft(evidence, asked, notes)
