"""Two more ways to get a widget besides the editor: from an answer, and by asking an agent.

* From an answer: the warehouse keeps each question it was asked in the read log. ``/v1/widget-drafts`` turns those behind an
  answer into drafts, for whoever may open that answer's sources. The person looks one over in the editor and saves it there.
* By an agent: ``widgets.add`` and ``widgets.update`` change the board of the person the agent works for, and nobody else's.

Either way the widget is the same recipe the editor makes, read again with its owner's own access. An agent writes the title
and the question, which can give away what it has read, so its widgets keep those labels (``label_ids``).
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any, Literal

from conclave_db import Database
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from session_svc.config.config_api import check_tool_policy_allowed
from session_svc.documents.artifacts_api import _scan_inline_dlp
from session_svc.files.room_files import active_task, log_reads
from session_svc.governance.content_guard import classify_and_check_room_content
from session_svc.platform_tools.task_access import is_alone
from session_svc.spaces.membership import _context_label_set, act_as
from session_svc.verification.citations_api import _load_citation_evidence, _task_sources
from session_svc.widgets.widgets_api import (
    FIELDS,
    KINDS,
    AgentsOrCoreCaller,
    RefreshMinutes,
    WidgetQuery,
    WidgetSpec,
    _own,
    _require,
    _title,
    add_widget,
    change_widget,
    widgets_of,
)

MAX_DRAFTS = 12
MOST_BARS = 12
NUMBERS = {f["field"] for f in FIELDS if f["type"] == "number"}
NAMES = {f["field"]: f["label"] for f in FIELDS}
KIND_NAMES = {k["kind"]: k["label"] for k in KINDS}
OPS = {
    "sum": "",
    "avg": "Average",
    "weighted_avg": "Weighted average",
    "min": "Lowest",
    "max": "Highest",
    "median": "Median",
    "count_distinct": "Different",
}


class CantKeep(ValueError):
    """Why a question can't be a widget, in words for a person or an agent."""


def check_fields(q: WidgetQuery) -> None:
    """The same rules the warehouse has, so a widget that can never load is refused with a reason when it is made."""

    def known(field: str | None, what: str, *, number: bool = False) -> None:
        if field not in NAMES or (number and field not in NUMBERS):
            fields = sorted(NUMBERS if number else NAMES)
            raise CantKeep(f"{what} can't use the field {field!r}. Choose from {', '.join(fields)}.")

    names: set[str] = set()
    for m in q.measures:
        if m.op == "count_distinct" or (m.op == "count" and m.field):
            known(m.field, m.name)
        elif m.op != "count":
            known(m.field, m.name, number=True)
        if m.op == "weighted_avg":
            known(m.weight_field, m.name, number=True)
        names.add(m.name)
    for group in q.group_by:
        known(group, "group_by")
        if group in NUMBERS:
            raise CantKeep(f"Results can't be grouped by {group!r}, as it is a figure.")
    for f in q.filters:
        known(f.field, "A filter")
    for r in q.ratios:
        if {r.numerator, r.denominator} - names:
            raise CantKeep(
                f"The ratio {r.name!r} has to be of two of the measures: {', '.join(sorted(names))}."
            )
    if set(q.share_of_total) - names:
        raise CantKeep(f"share_of_total has to name measures: {', '.join(sorted(names))}.")
    figures = names | {r.name for r in q.ratios} | {f"{s}_share" for s in q.share_of_total}
    if len(figures) != len(q.measures) + len(q.ratios) + len(q.share_of_total) or figures & {
        *q.group_by,
        "period",
        "row_count",
    }:
        raise CantKeep("Each column needs a name of its own.")
    if q.compare_days:
        figures |= {
            f"{m}_{end}"
            for m in names | {r.name for r in q.ratios}
            for end in ("prior", "change", "pct_change")
        }
    if wrong := {h.measure for h in q.having} - figures:
        raise CantKeep(f"having names no such figure: {', '.join(sorted(wrong))}.")
    if (
        wrong := {s.field for s in q.sort_by}
        - figures
        - set(q.group_by)
        - ({"period"} if q.series_by else set())
    ):
        raise CantKeep(f"sort_by names no such column: {', '.join(sorted(wrong))}.")


def label_of(q: WidgetQuery, column: str) -> str:
    """A column in words: "Exposure", "Average limit", "Records", "Limit used"."""
    m = next((m for m in q.measures if m.name == column), None)
    if not m:
        return column.replace("_", " ").capitalize()[:60]
    if m.op == "count":
        return "Records"
    name = NAMES.get(m.field or "", m.field or "")
    return f"{OPS[m.op]} {name if name == 'P&L' else name.lower()}" if OPS[m.op] else name


def _date(text: str) -> date:
    return date.fromisoformat(text.strip())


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


class DraftsIn(BaseModel):
    """The questions behind an answer, or the one named."""

    viewer: str = Field(min_length=1, max_length=120)
    message_id: str | None = Field(default=None, max_length=120)
    task_id: str | None = Field(default=None, max_length=120)
    object_ref: str | None = Field(default=None, max_length=256)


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


def build_widget_making_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/widget-drafts")
    def drafts(body: DraftsIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """The questions behind an answer as widgets, or why one can't be. Whoever can't open a source doesn't hear of it."""
        if bool(body.message_id) == bool(body.task_id):
            raise HTTPException(422, "give a message_id or a task_id")
        with db.tx() as conn:
            _require(conn, body.viewer)
            refs = [body.object_ref] if body.object_ref else []
            if not refs:
                run = conn.execute(
                    "select root_task_id from task where task_id = coalesce(%s, (select task_id from message where message_id = %s))",
                    (body.task_id, body.message_id),
                ).fetchone()
                refs = (
                    [s["object_ref"] for s in _task_sources(conn, run["root_task_id"]) if s.get("widget")]
                    if run
                    else []
                )
        out = []
        for ref in refs:
            if len(out) == MAX_DRAFTS:
                break
            try:
                source = _load_citation_evidence(
                    db, "store1", ref, body.viewer, message_id=body.message_id, task_id=body.task_id
                )
            except HTTPException:
                if body.object_ref:
                    raise
                continue
            evidence = source["evidence"]
            about = {"object_ref": ref, "about": str(evidence.get("plain_query") or source["title"])[:400]}
            if not isinstance(evidence.get("query"), dict):
                out.append(
                    {
                        **about,
                        "problem": "This answer is from before widgets could be made from one. Ask again to get one.",
                    }
                )
                continue
            try:
                out.append({**about, **draft_from(evidence, source["read_at"])})
            except CantKeep as exc:
                out.append({**about, "problem": str(exc)})
        return {"drafts": out}

    @router.get("/v1/tasks/{task_id}/widgets")
    def agent_list(task_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`widgets.list`: what is on the person's Home. Theirs alone, so not where others would read the answer."""
        with db.tx() as conn:
            task, space = _acting(conn, task_id, "widgets.list")
            if not is_alone(conn, space):
                raise HTTPException(
                    403,
                    "others are in this session, and Home is private. Ask the person to do this in a session of their own",
                )
            owner = task["requested_by"]
            mine = widgets_of(conn, owner, viewer_permitted(conn, owner))
            log_reads(
                conn,
                task,
                "conclave",
                [
                    (
                        w["widget_id"],
                        w["label_ids"],
                        {"kind": "widget", "title": w["title"], "private_to_owner": owner},
                    )
                    for w in mine
                    if w["label_ids"]
                ],
            )
            return {
                "widgets": [
                    {
                        "widget_id": w["widget_id"],
                        "title": w["title"],
                        "size": w["size"],
                        "refresh_minutes": w["refresh_minutes"],
                        **w["spec"],
                    }
                    for w in mine
                ]
            }

    @router.post("/v1/tasks/{task_id}/widgets", status_code=201)
    def agent_add(task_id: str, body: AgentWidgetIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`widgets.add`: one more widget on the Home of the person who asked."""
        with db.tx() as conn:
            task, space = _acting(conn, task_id, "widgets.add")
            spec = _agent_spec(body)
            return _made(
                add_widget(
                    conn,
                    task["requested_by"],
                    title=body.title,
                    spec=spec,
                    size=body.size,
                    refresh_minutes=body.refresh_minutes,
                    label_ids=_labels(conn, task, space, body.title, spec),
                )
            )

    @router.post("/v1/tasks/{task_id}/widgets/{widget_id}")
    def agent_change(
        task_id: str, widget_id: str, body: AgentWidgetPatchIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """`widgets.update`: what is given replaces what the widget has. The rest stays."""
        with db.tx() as conn:
            task, space = _acting(conn, task_id, "widgets.update")
            act_as(conn, task["requested_by"])
            was = _own(conn, widget_id, task["requested_by"])
            asks = body.model_dump(
                include={"block", "query", "value", "labels", "percent"}, exclude_none=True
            )
            if asks and was["spec"]["type"] != "data":
                raise HTTPException(
                    422, "this widget lists the person's own items, so only its title and size can change"
                )
            spec = _agent_spec(body, was["spec"]) if asks else None
            labels = _labels(conn, task, space, body.title, spec) if spec or body.title else None
            change_widget(
                conn,
                was,
                title=body.title,
                spec=spec,
                size=body.size,
                refresh_minutes=body.refresh_minutes,
                label_ids=labels,
            )
            return _made(widget_id)

    return router
