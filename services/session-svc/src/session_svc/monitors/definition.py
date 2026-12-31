"""What a monitor is asked to do: the definition people, drafts and agents all send, checked and stored one way."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Literal

from conclave_service import new_id
from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError

from session_svc.claims.evidence.tables import normalize
from session_svc.monitors.checks.taking_readings import take_readings
from session_svc.monitors.readings.subjects import Found
from session_svc.monitors.rules import conditions as rules_conditions
from session_svc.monitors.rules import units
from session_svc.monitors.schedule import ScheduleIn, clean_schedule, next_check
from session_svc.spaces.epochs import members

MAX_CELLS = 40
MAX_PER_SPACE = 200


class FigureIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=300, description="Which test, which period, which facility")


class ConditionIn(BaseModel):
    type: Literal["below", "above", "crosses", "change", "becomes", "any_change", "new_document"]
    subject: str | None = Field(
        default=None, max_length=120, description="A subject's name; leave out for all"
    )
    figure: str | None = Field(default=None, max_length=120, description="A figure's name; leave out for all")
    limit: str | None = Field(
        default=None, max_length=40, description="below, above, crosses: 10%, 4.5x, $250m, BB-"
    )
    margin: str | None = Field(default=None, max_length=40)
    by: str | None = Field(
        default=None, max_length=40, description="change: how much, such as 5%, 0.25x, $10m"
    )
    relative: bool = Field(default=False, description="change: `by` is a percentage of the value itself")
    since: Literal["last", "baseline"] = "last"
    direction: Literal["either", "up", "down"] = "either"
    value: str | None = Field(default=None, max_length=120, description="becomes: the value")


class MonitorIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    subjects: list[str] = Field(min_length=1, max_length=20)
    figures: list[FigureIn] = Field(default_factory=list, max_length=8)
    conditions: list[ConditionIn] = Field(min_length=1, max_length=20)
    schedule: ScheduleIn = Field(default_factory=ScheduleIn)
    on_changes: list[Literal["files", "documents", "data"]] = Field(default_factory=list, max_length=3)
    tell: Literal["people", "everyone"] = "people"
    tell_people: list[str] = Field(default_factory=list, max_length=50)
    post_in_room: bool = False
    daily_limit: int = Field(default=12, ge=1, le=48)


def _named(items: list[dict], prefix: str, old: list[dict]) -> list[dict]:
    """Give each name an id, keeping the one it had so its history stays with it."""
    seen: dict[str, dict] = {}
    known = {normalize(o["name"]): o["id"] for o in old}
    for item in items:
        name = " ".join(item["name"].split())
        if not name:
            raise HTTPException(400, "a name can't be empty")
        key = normalize(name)
        if key not in seen:
            seen[key] = {**item, "id": known.get(key) or new_id(prefix), "name": name}
    return list(seen.values())


def clean_definition(body: MonitorIn, *, old: dict | None = None) -> dict[str, Any]:
    """Check a definition and return the columns to store. Errors say what to change, for people and agents alike."""
    old = old or {"subjects": [], "figures": [], "conditions": []}
    if any(len(s) > 120 for s in body.subjects):
        raise HTTPException(400, "a subject's name is too long")
    subjects = _named([{"name": s} for s in body.subjects], "sub", old["subjects"])
    figures = _named([f.model_dump() for f in body.figures], "fig", old["figures"])
    if len(subjects) * len(figures) > MAX_CELLS:
        raise HTTPException(
            400,
            f"{len(subjects)} subjects by {len(figures)} figures is too many for one monitor (at most {MAX_CELLS} in all)",
        )
    ids = {
        "subject": {normalize(s["name"]): s["id"] for s in subjects},
        "figure": {normalize(f["name"]): f["id"] for f in figures},
    }
    known = {
        json.dumps({k: v for k, v in c.items() if k != "id"}, sort_keys=True): c["id"]
        for c in old["conditions"]
    }
    conditions: list[dict[str, Any]] = []
    for i, c in enumerate(body.conditions, 1):
        raw = c.model_dump()
        for part in ("subject", "figure"):
            if raw[part]:
                found = ids[part].get(normalize(raw[part]))
                if not found:
                    raise HTTPException(
                        400, f"condition {i} is about “{raw[part]}”, which isn't one of the {part}s"
                    )
                raw[part] = found
        try:
            clean = rules_conditions.clean_condition(raw)
        except units.ValueProblem as exc:
            raise HTTPException(400, f"condition {i}: {exc}") from exc
        if clean["type"] != "new_document" and not figures:
            raise HTTPException(400, f"condition {i} needs a figure to watch")
        key = json.dumps(clean, sort_keys=True)
        if any(
            key == json.dumps({k: v for k, v in x.items() if k != "id"}, sort_keys=True) for x in conditions
        ):
            continue
        conditions.append({"id": known.get(key) or new_id("cnd"), **clean})
    on_changes = sorted(set(body.on_changes))
    schedule = clean_schedule(body.schedule)
    if any(c["type"] == "new_document" for c in conditions) and not {"files", "documents"} & set(on_changes):
        on_changes = sorted({*on_changes, "files", "documents"})
    if not figures:
        schedule = {"every": "none", "timezone": schedule["timezone"]}
        on_changes = [c for c in on_changes if c != "data"]
    if schedule["every"] == "none" and not on_changes:
        raise HTTPException(400, "choose when to check: on a schedule, when something changes, or both")
    return {
        "name": " ".join(body.name.split()) or subjects[0]["name"],
        "subjects": subjects,
        "figures": figures,
        "conditions": conditions,
        "schedule": schedule,
        "on_changes": on_changes,
        "tell": body.tell,
        "post_in_room": body.post_in_room,
        "daily_limit": body.daily_limit,
    }


def clean_people(conn, space_id: str, people: list[str], default: str) -> list[str]:
    """Only people in the space can be told. ``default`` is told when nobody is named."""
    inside = set(members(conn, space_id))
    wanted = list(dict.fromkeys(people)) or [default]
    outside = [p for p in wanted if p not in inside]
    if outside:
        raise HTTPException(400, "only people in this space can be told")
    return wanted


def parse_definition(raw: dict[str, Any]) -> MonitorIn:
    try:
        return MonitorIn.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        raise HTTPException(400, f"{'.'.join(str(p) for p in first['loc'])}: {first['msg']}") from exc


def create_monitor(
    conn,
    *,
    space: dict,
    definition: dict[str, Any],
    tell_people: list[str],
    created_by: str,
    epoch: int,
    label_ids: list[int],
    state: str = "watching",
    state_reason: str = "",
    source_task_id: str | None = None,
    source_call: str | None = None,
    source_message_id: str | None = None,
) -> dict:
    n = conn.execute(
        "select count(*)::int as n from monitor where space_id = %s", (space["space_id"],)
    ).fetchone()["n"]
    if n >= MAX_PER_SPACE:
        raise HTTPException(400, f"this space already has {MAX_PER_SPACE} monitors; delete one first")
    d = definition
    return conn.execute(
        """insert into monitor (monitor_id, space_id, epoch, label_ids, name, created_by, run_as, state, state_reason,
                 subjects, figures, conditions, schedule, on_changes, tell, tell_people, post_in_room, daily_limit,
                 next_check_at, source_task_id, source_call, source_message_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
        (
            new_id("mon"), space["space_id"], epoch, sorted(set(label_ids)), d["name"], created_by, created_by, state,
            state_reason, json.dumps(d["subjects"]), json.dumps(d["figures"]), json.dumps(d["conditions"]),
            json.dumps(d["schedule"]), d["on_changes"], d["tell"], tell_people, d["post_in_room"], d["daily_limit"],
            next_check(d["schedule"]), source_task_id, source_call, source_message_id,
        ),
    ).fetchone()  # fmt: skip


def start_from(
    conn, m: dict, found: dict[tuple[str, str], Found], *, task_id: str, epoch: int, labels: list[int]
) -> None:
    """Keep the values the person or agent already looked up as the monitor's first readings, without alerting."""
    if not found:
        return
    check_id = new_id("mck")
    conn.execute(
        """insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, trigger, status, task_id, ended_at)
           values (%s, %s, %s, %s, %s, 'created', 'ok', %s, %s)""",
        (check_id, m["monitor_id"], m["space_id"], epoch, labels, task_id, datetime.now(UTC)),
    )
    take_readings(conn, m, found, check_id=check_id, epoch=epoch, labels=labels, quiet=True)


def update_definition(conn, m: dict, definition: dict[str, Any], tell_people: list[str]) -> dict:
    """Replace what a monitor watches. A condition that didn't change keeps knowing whether it was already told."""
    d = definition
    keep = {c["id"] for c in d["conditions"]}
    tripped = {k: v for k, v in m["tripped"].items() if k.rsplit("|", 1)[-1] in keep}
    return conn.execute(
        """update monitor set name = %s, subjects = %s, figures = %s, conditions = %s, schedule = %s, on_changes = %s,
                  tell = %s, tell_people = %s, post_in_room = %s, daily_limit = %s, tripped = %s, next_check_at = %s,
                  retry_at = null, fail_count = 0, told_attention = false, updated_at = now(),
                  state = case when state = 'attention' then 'watching' else state end,
                  state_reason = case when state = 'attention' then '' else state_reason end
           where monitor_id = %s returning *""",
        (
            d["name"], json.dumps(d["subjects"]), json.dumps(d["figures"]), json.dumps(d["conditions"]),
            json.dumps(d["schedule"]), d["on_changes"], d["tell"], tell_people, d["post_in_room"], d["daily_limit"],
            json.dumps(tripped), next_check(d["schedule"]), m["monitor_id"],
        ),
    ).fetchone()  # fmt: skip


def match_readings(
    definition: dict[str, Any], entries: list[tuple[str, str, Found]]
) -> dict[tuple[str, str], Found]:
    """Line up readings given by name with the definition's ids. Values for something it doesn't watch are dropped."""
    subjects = {normalize(s["name"]): s["id"] for s in definition["subjects"]}
    figures = {normalize(f["name"]): f["id"] for f in definition["figures"]}
    out = {}
    for subject, figure, found in entries:
        key = (subjects.get(normalize(subject)), figures.get(normalize(figure)))
        if key[0] and key[1] and found.status == "value":
            out[key] = found
    return out
