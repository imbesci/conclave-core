"""The board: each person's home page, made of widgets that read the firm's data with that person's own access.

A widget is a recipe, not code: which question to ask of a data source (`WidgetQuery`) and which block shows the answer.
The browser draws the blocks, so nothing anybody or any agent writes here can run.

How one is read again:
1. The agents API asks which widgets are due (`/v1/widget-reads`). That opens one short task in the person's own
   workspace, allowed to use `store1.query` and nothing else. No model runs.
2. It calls the data source with a token the broker makes for that task. The broker's checks, the row rules of the data
   source, the read log and the audit trail are the same as for an agent's read.
3. It hands the answers in (`/done`), which stores them with the labels they were made from and ends the task.

A stored answer is shown only while its owner may read everything it was made from, checked at every view.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from session_svc.calculators.library import require_active_human
from session_svc.features.features import is_feature_enabled
from session_svc.governance.compliance import expire_wall_crossings
from session_svc.spaces.membership import _ensure_personal_space, act_as

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

FEATURE = "board"
TOOL = "store1.query"
PREVIEW = "preview"
MAX_WIDGETS = 40
MAX_READS_PER_MINUTE = 30
MAX_STORED_ROWS = 400
MAX_SOURCE_ROWS = 200
MAX_STORED_BYTES = 200_000
READING_SECONDS = 40
RETRY_SECONDS = 60
FORCE_SECONDS = 5

Name = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
RecordKind = Literal["exposure", "position", "deal", "memo", "note"]

FIELDS: list[dict[str, Any]] = [
    {"field": "exposure", "label": "Exposure", "type": "number", "kinds": ["exposure"]},
    {"field": "limit", "label": "Limit", "type": "number", "kinds": ["exposure"]},
    {"field": "notional", "label": "Notional", "type": "number", "kinds": ["position"]},
    {"field": "pnl", "label": "P&L", "type": "number", "kinds": ["position"]},
    {
        "field": "issuer",
        "label": "Issuer",
        "type": "text",
        "kinds": ["exposure", "position", "deal", "memo", "note"],
    },
    {"field": "sector", "label": "Sector", "type": "text", "kinds": ["exposure", "position", "deal"]},
    {"field": "rating", "label": "Rating", "type": "text", "kinds": ["exposure", "position"]},
    {"field": "book", "label": "Book", "type": "text", "kinds": ["position"]},
    {"field": "desk", "label": "Desk", "type": "text", "kinds": ["position"]},
    {
        "field": "title",
        "label": "Title",
        "type": "text",
        "kinds": ["exposure", "position", "deal", "memo", "note"],
    },
]
KINDS = [
    {"kind": "exposure", "label": "Exposures"},
    {"kind": "position", "label": "Positions"},
    {"kind": "deal", "label": "Deals"},
    {"kind": "memo", "label": "Memos"},
    {"kind": "note", "label": "Notes"},
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Measure(Strict):
    name: str = Name
    op: Literal["sum", "avg", "weighted_avg", "min", "max", "count", "count_distinct", "median"]
    field: str | None = Field(default=None, max_length=40)
    weight_field: str | None = Field(default=None, max_length=40)


class Filter(Strict):
    field: str = Field(max_length=40)
    op: Literal["eq", "neq", "in", "not_in", "between", "gt", "gte", "lt", "lte", "contains", "is_empty"]
    value: bool | float | str | list[float | str]

    @field_validator("value")
    @classmethod
    def _short(cls, v: Any) -> Any:
        items = v if isinstance(v, list) else [v]
        if len(items) > 50 or any(isinstance(x, str) and (len(x) > 200 or "\x00" in x) for x in items):
            raise ValueError("a filter takes up to 50 values of up to 200 characters")
        return v


class Ratio(Strict):
    name: str = Name
    numerator: str = Name
    denominator: str = Name


class Having(Strict):
    measure: str = Field(max_length=48)
    op: Literal["eq", "neq", "gt", "gte", "lt", "lte", "between"]
    value: float | list[float]


class Sort(Strict):
    field: str = Field(max_length=48)
    direction: Literal["asc", "desc"] = "desc"


class WidgetQuery(Strict):
    """The arguments of `store1.query`, held to what fits on a card. Dates are relative, so a saved question stays current."""

    kind: RecordKind
    measures: list[Measure] = Field(min_length=1, max_length=6)
    filters: list[Filter] = Field(default_factory=list, max_length=10)
    group_by: list[str] = Field(default_factory=list, max_length=2)
    ratios: list[Ratio] = Field(default_factory=list, max_length=4)
    share_of_total: list[str] = Field(default_factory=list, max_length=2)
    having: list[Having] = Field(default_factory=list, max_length=4)
    sort_by: list[Sort] = Field(default_factory=list, max_length=2)
    limit: int = Field(default=10, ge=1, le=100)
    series_by: Literal["day", "month", "quarter"] | None = None
    last_days: int | None = Field(default=None, ge=1, le=1100)
    compare_days: int | None = Field(default=None, ge=1, le=366)

    @model_validator(mode="after")
    def _fits(self) -> WidgetQuery:
        if self.series_by and self.compare_days:
            raise ValueError("a question over time can't also be compared with an earlier day")
        if self.last_days and not self.series_by:
            raise ValueError("last_days needs series_by")
        return self

    def args(self, today: datetime) -> dict[str, Any]:
        out = self.model_dump(exclude={"last_days", "compare_days"}, exclude_defaults=True, exclude_none=True)
        out["kind"], out["limit"] = self.kind, self.limit
        if self.series_by:
            out.setdefault("sort_by", [{"field": "period", "direction": "desc"}])
            out["start_date"] = (today - timedelta(days=self.last_days or 365)).date().isoformat()
        if self.compare_days:
            out["compare_to"] = (today - timedelta(days=self.compare_days)).date().isoformat()
        return out


class WidgetSpec(Strict):
    """`inbox` and `recent` are built from what the page already has. `data` reads a source."""

    type: Literal["data", "inbox", "recent"]
    block: Literal["number", "table", "bar", "line", "donut"] | None = None
    query: WidgetQuery | None = None
    value: str | None = Field(default=None, max_length=48)
    labels: dict[str, str] = Field(default_factory=dict, max_length=20)
    percent: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("labels")
    @classmethod
    def _names(cls, v: dict[str, str]) -> dict[str, str]:
        if any(
            not re.fullmatch(r"[a-z][a-z0-9_]{0,59}", k) or not 0 < len(t.strip()) <= 60 or "\x00" in t
            for k, t in v.items()
        ):
            raise ValueError("each label names a column in up to 60 characters")
        return {k: t.strip() for k, t in v.items()}

    @model_validator(mode="after")
    def _block_fits(self) -> WidgetSpec:
        if self.type != "data":
            if self.block or self.query:
                raise ValueError(f"a widget of type {self.type} takes no block or query")
            return self
        q = self.query
        if not self.block or not q:
            raise ValueError("a data widget needs a block and a query")
        if self.block == "number" and (q.group_by or q.series_by):
            raise ValueError("a number shows one total, so it can't be grouped")
        if self.block == "line" and not q.series_by:
            raise ValueError("a line needs a time step")
        if self.block in ("bar", "donut") and (q.series_by or len(q.group_by) != 1):
            raise ValueError(f"a {self.block} chart needs exactly one group")
        if self.block == "line" and len(q.group_by) > 1:
            raise ValueError("a line can be split by one group")
        if self.value is not None and self.value not in self.columns():
            raise ValueError(f"unknown column {self.value!r}")
        return self

    def args(self, today: datetime) -> dict[str, Any]:
        assert self.query
        out = self.query.args(today)
        return {**out, "limit": MAX_SOURCE_ROWS} if self.block == "line" else out

    def columns(self) -> set[str]:
        q = self.query
        return (
            {m.name for m in q.measures}
            | {r.name for r in q.ratios}
            | {f"{s}_share" for s in q.share_of_total}
            if q
            else set()
        )


def _measure(name: str, op: str, field: str | None = None) -> dict[str, Any]:
    return {"name": name, "op": op, **({"field": field} if field else {})}


EXPOSURE = _measure("total_exposure", "sum", "exposure")
LIMIT = _measure("total_limit", "sum", "limit")
NOTIONAL = _measure("total_notional", "sum", "notional")
PNL = _measure("total_pnl", "sum", "pnl")
USED = {"name": "used", "numerator": "total_exposure", "denominator": "total_limit"}
WORDS = {
    "total_exposure": "Exposure",
    "total_limit": "Limit",
    "total_notional": "Notional",
    "total_pnl": "P&L",
    "used": "Limit used",
    "records": "Records",
}


def _data(
    block: str,
    kind: str,
    measures: list[dict],
    *,
    value: str | None = None,
    percent: list[str] | None = None,
    **query,
):
    names = [m["name"] for m in measures] + [r["name"] for r in query.get("ratios", [])]
    return {
        "type": "data",
        "block": block,
        "query": {"kind": kind, "measures": measures, **query},
        "value": value or names[0],
        "labels": {n: WORDS[n] for n in names if n in WORDS},
        "percent": percent or [],
    }


PRESETS: list[dict[str, Any]] = [
    {
        "key": "inbox",
        "title": "For you",
        "description": "What waits for you to decide or answer, then your unread notifications.",
        "size": "m",
        "default": True,
        "spec": {"type": "inbox"},
    },
    {
        "key": "recent",
        "title": "Recent chats",
        "description": "The chats you were in last.",
        "size": "m",
        "default": True,
        "spec": {"type": "recent"},
    },
    {
        "key": "exposure_total",
        "title": "Total exposure",
        "description": "All the exposure you can see, in one number.",
        "size": "s",
        "default": True,
        "spec": _data("number", "exposure", [EXPOSURE]),
    },
    {
        "key": "limit_used",
        "title": "Limit used",
        "description": "Exposure as a share of the limits set for it.",
        "size": "s",
        "default": True,
        "spec": _data("number", "exposure", [EXPOSURE, LIMIT], ratios=[USED], value="used", percent=["used"]),
    },
    {
        "key": "pnl_total",
        "title": "P&L",
        "description": "Profit and loss across the positions you can see.",
        "size": "s",
        "default": True,
        "spec": _data("number", "position", [PNL]),
    },
    {
        "key": "notional_total",
        "title": "Notional",
        "description": "The size of the positions you can see.",
        "size": "s",
        "default": True,
        "spec": _data("number", "position", [NOTIONAL]),
    },
    {
        "key": "exposure_sector",
        "title": "Exposure by sector",
        "description": "Where the exposure sits.",
        "size": "m",
        "default": True,
        "spec": _data(
            "bar", "exposure", [EXPOSURE], group_by=["sector"], sort_by=[{"field": "total_exposure"}]
        ),
    },
    {
        "key": "limits_issuer",
        "title": "Closest to their limit",
        "description": "Issuers by how much of their limit is used.",
        "size": "m",
        "default": True,
        "spec": _data(
            "table",
            "exposure",
            [EXPOSURE, LIMIT],
            ratios=[USED],
            group_by=["issuer"],
            value="used",
            percent=["used"],
            sort_by=[{"field": "used"}],
        ),
    },
    {
        "key": "pnl_book",
        "title": "P&L by book",
        "description": "Which books make and lose money.",
        "size": "m",
        "default": False,
        "spec": _data("bar", "position", [PNL], group_by=["book"], sort_by=[{"field": "total_pnl"}]),
    },
    {
        "key": "rating_mix",
        "title": "Exposure by rating",
        "description": "How the exposure splits across ratings.",
        "size": "m",
        "default": False,
        "spec": _data(
            "donut",
            "exposure",
            [EXPOSURE],
            group_by=["rating"],
            sort_by=[{"field": "total_exposure"}],
            limit=8,
        ),
    },
    {
        "key": "positions_issuer",
        "title": "Largest positions",
        "description": "Notional and P&L for each issuer.",
        "size": "m",
        "default": False,
        "spec": _data(
            "table", "position", [NOTIONAL, PNL], group_by=["issuer"], sort_by=[{"field": "total_notional"}]
        ),
    },
    {
        "key": "exposure_time",
        "title": "Exposure over time",
        "description": "Total exposure for each month of the last year.",
        "size": "l",
        "default": False,
        "spec": _data("line", "exposure", [EXPOSURE], series_by="month", last_days=365, limit=100),
    },
]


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


def _require(conn, principal_id: str) -> None:
    require_active_human(conn, principal_id)
    if not is_feature_enabled(conn, FEATURE, principal_id):
        raise HTTPException(403, "the board is turned off")


def _one_at_a_time(conn, principal_id: str) -> None:
    """One person's changes and reads go one after the other, so the limits below hold with several tabs open."""
    conn.execute("select pg_advisory_xact_lock(hashtextextended('board:' || %s, 0))", (principal_id,))


def _insert(
    conn,
    owner: str,
    *,
    title: str,
    spec: dict,
    size: str,
    position: int,
    refresh_minutes: int = 15,
    label_ids: list[int] | None = None,
    share_id: str | None = None,
) -> str:
    widget_id = new_id("wg")
    conn.execute(
        """insert into widget (widget_id, owner_id, title, spec, size, position, refresh_minutes, label_ids, share_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            widget_id,
            owner,
            title,
            json.dumps(spec),
            size,
            position,
            refresh_minutes,
            label_ids or [],
            share_id,
        ),
    )
    return widget_id


def add_widget(
    conn,
    owner: str,
    *,
    title: str,
    spec: WidgetSpec,
    size: str,
    refresh_minutes: int,
    label_ids: list[int] | None = None,
) -> str:
    """Put a widget last on somebody's board. ``label_ids`` are of what an agent had read when it wrote the title and the question."""
    act_as(conn, owner)
    _require(conn, owner)
    _one_at_a_time(conn, owner)
    _seed(conn, owner)
    have = conn.execute(
        "select count(*)::int as n, coalesce(max(position), -1) + 1 as next from widget where owner_id = %s and share_id is null",
        (owner,),
    ).fetchone()
    if have["n"] >= MAX_WIDGETS:
        raise HTTPException(409, f"a board holds up to {MAX_WIDGETS} widgets; remove one first")
    return _insert(
        conn,
        owner,
        title=title,
        spec=_dump(spec),
        size=size,
        position=have["next"],
        refresh_minutes=refresh_minutes,
        label_ids=label_ids,
    )


def change_widget(
    conn,
    was: dict[str, Any],
    *,
    title: str | None,
    spec: WidgetSpec | None,
    size: str | None,
    refresh_minutes: int | None,
    label_ids: list[int] | None = None,
) -> None:
    new = _dump(spec) if spec else was["spec"]
    conn.execute(
        """update widget set title = %s, spec = %s, size = %s, refresh_minutes = %s, label_ids = %s, updated_at = now()
           where widget_id = %s""",
        (
            title or was["title"],
            json.dumps(new),
            size or was["size"],
            refresh_minutes or was["refresh_minutes"],
            sorted({*was["label_ids"], *(label_ids or [])}),
            was["widget_id"],
        ),
    )
    if new != was["spec"]:
        conn.execute("delete from widget_result where widget_id = %s", (was["widget_id"],))


def _seed(conn, owner: str) -> None:
    """A new board starts with the defaults. Only once: one that was emptied stays empty."""
    if not conn.execute(
        "insert into board (principal_id) values (%s) on conflict do nothing returning 1", (owner,)
    ).fetchone():
        return
    for i, p in enumerate(p for p in PRESETS if p["default"]):
        _insert(
            conn,
            owner,
            title=p["title"],
            spec=_dump(WidgetSpec.model_validate(p["spec"])),
            size=p["size"],
            position=i,
        )


def _dump(spec: WidgetSpec) -> dict[str, Any]:
    return spec.model_dump(exclude_none=True, exclude_defaults=True) | {"type": spec.type}


def _current_epoch(conn, owner: str) -> int | None:
    row = conn.execute(
        "select current_epoch from space where space_id = %s", (f"personal_{owner}",)
    ).fetchone()
    return int(row["current_epoch"]) if row else None


def _due(w: dict, epoch: int | None, now: datetime, *, force: bool = False) -> bool:
    if w["spec"]["type"] != "data":
        return False
    if w["reading_at"] and w["reading_at"] > now - timedelta(seconds=READING_SECONDS):
        return False
    if force:
        return not w["tried_at"] or w["tried_at"] < now - timedelta(seconds=FORCE_SECONDS)
    if w["error"] and w["tried_at"] and w["tried_at"] > now - timedelta(seconds=RETRY_SECONDS):
        return False
    return (
        not w["fetched_at"]
        or bool(w["error"])
        or w["epoch"] != epoch
        or w["fetched_at"] < now - timedelta(minutes=w["refresh_minutes"])
    )


_WIDGETS = """
select w.*, r.rows, coalesce(r.label_ids, '{}') as answer_labels, r.epoch, r.fetched_at, r.tried_at, r.reading_at, r.error
from widget w left join widget_result r using (widget_id)
where w.owner_id = %s and w.share_id is not distinct from %s order by w.position, w.created_at, w.widget_id
"""


def widgets_of(conn, owner: str, mine: set[int], share_id: str | None = None) -> list[dict[str, Any]]:
    """The widgets on their own Home, or their copies of those on a team board, without those an agent wrote from something they may no longer read."""
    return [
        w
        for w in conn.execute(_WIDGETS, (owner, share_id)).fetchall()
        if label_set_readable(w["label_ids"], mine)
    ]


def _board(conn, viewer: str, share_id: str | None = None) -> dict[str, Any]:
    now, epoch = datetime.now(UTC), _current_epoch(conn, viewer)
    mine = viewer_permitted(conn, viewer)
    out = []
    for w in widgets_of(conn, viewer, mine, share_id):
        readable = label_set_readable(w["answer_labels"], mine)
        out.append(
            {
                **{
                    k: w[k]
                    for k in (
                        "widget_id",
                        "title",
                        "spec",
                        "size",
                        "refresh_minutes",
                        "created_at",
                        "updated_at",
                    )
                },
                "rows": w["rows"] if readable else None,
                "fetched_at": w["fetched_at"] if readable else None,
                "error": w["error"],
                "due": _due(w, epoch, now) or not readable,
            }
        )
    return {"widgets": out, "max_widgets": MAX_WIDGETS}


def _own(conn, widget_id: str, actor: str) -> dict[str, Any]:
    """One on their own Home. A copy from a team board is for reading only."""
    row = conn.execute(
        "select * from widget where widget_id = %s and owner_id = %s and share_id is null for update",
        (widget_id, actor),
    ).fetchone()
    if not row:
        raise HTTPException(404, "widget not found")
    return row


def _stored_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flat values only, and no more than a card can show."""
    flat = [
        {
            str(k)[:60]: (v[:500] if isinstance(v, str) else v)
            for k, v in r.items()
            if v is None or isinstance(v, bool | int | float | str)
        }
        for r in rows[:MAX_STORED_ROWS]
    ]
    while flat and len(json.dumps(flat)) > MAX_STORED_BYTES:
        flat = flat[: len(flat) // 2]
    return flat


def build_widgets_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/board")
    def board(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            _seed(conn, viewer)
            return _board(conn, viewer)

    @router.get("/v1/widget-sources")
    def sources(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """What a widget can be made of: the records, their fields, and ready-made ones to start from."""
        with db.tx() as conn:
            _require(conn, viewer)
        return {"kinds": KINDS, "fields": FIELDS, "presets": PRESETS}

    @router.post("/v1/widgets", status_code=201)
    def add(body: WidgetIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            widget_id = add_widget(
                conn,
                body.actor,
                title=body.title,
                spec=body.spec,
                size=body.size,
                refresh_minutes=body.refresh_minutes,
            )
            return {"widget_id": widget_id}

    @router.patch("/v1/widgets/{widget_id}")
    def change(widget_id: str, body: WidgetPatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            act_as(conn, body.actor)
            _require(conn, body.actor)
            was = _own(conn, widget_id, body.actor)
            change_widget(
                conn,
                was,
                title=body.title,
                spec=body.spec,
                size=body.size,
                refresh_minutes=body.refresh_minutes,
            )
            return {"widget_id": widget_id}

    @router.delete("/v1/widgets/{widget_id}")
    def remove(widget_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            act_as(conn, actor)
            _require(conn, actor)
            _own(conn, widget_id, actor)
            from session_svc.widgets.sharing import end_for_widget

            end_for_widget(conn, widget_id, actor)
            conn.execute("delete from widget where widget_id = %s", (widget_id,))
            return {"ok": True}

    @router.put("/v1/board/order")
    def order(body: OrderIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Put the widgets in this order. Ones not named, such as one just added in another tab, go after them."""
        with db.tx() as conn:
            act_as(conn, body.actor)
            _require(conn, body.actor)
            _one_at_a_time(conn, body.actor)
            have = [
                r["widget_id"]
                for r in conn.execute(
                    "select widget_id from widget where owner_id = %s and share_id is null order by position, created_at, widget_id",
                    (body.actor,),
                ).fetchall()
            ]
            named = [w for w in dict.fromkeys(body.widget_ids) if w in have]
            wanted = named + [w for w in have if w not in named]
            conn.execute(
                """update widget w set position = n.i::int from unnest(%s::text[]) with ordinality as n (widget_id, i)
                   where w.widget_id = n.widget_id and w.position is distinct from n.i::int""",
                (wanted,),
            )
            return {"ok": True}

    @router.post("/v1/widget-reads")
    def begin(body: ReadsIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require(conn, body.viewer)
            _one_at_a_time(conn, body.viewer)
            expire_wall_crossings(conn, principal_id=body.viewer)
            space_id = _ensure_personal_space(conn, body.viewer)
            now, epoch = datetime.now(UTC), _current_epoch(conn, body.viewer)
            conn.execute(
                """update task set status = 'failed', ended_at = now()
                   where requested_by = %s and purpose = 'widget' and status = 'running' and created_at < now() - interval '2 minutes'""",
                (body.viewer,),
            )
            if body.preview:
                if body.preview.type != "data":
                    raise HTTPException(422, "only a data widget can be previewed")
                reads = [(PREVIEW, body.preview)]
            else:
                from session_svc.widgets.team_boards import boards_named

                mine = viewer_permitted(conn, body.viewer)
                on = [None, *boards_named(conn, body.viewer, body.widget_ids or [])]
                reads = [
                    (w["widget_id"], WidgetSpec.model_validate(w["spec"]))
                    for share_id in on
                    for w in widgets_of(conn, body.viewer, mine, share_id)
                    if (body.widget_ids is None or w["widget_id"] in body.widget_ids)
                    and _due(
                        w, epoch, now, force=body.force or not label_set_readable(w["answer_labels"], mine)
                    )
                ]
            if not reads:
                return {"task_id": None, "reads": []}
            recent = conn.execute(
                "select count(*)::int as n from task where requested_by = %s and purpose = 'widget' and created_at > now() - interval '1 minute'",
                (body.viewer,),
            ).fetchone()["n"]
            if recent >= MAX_READS_PER_MINUTE:
                raise HTTPException(429, "that is a lot of refreshing; try again in a minute")
            task_id = new_id("t")
            conn.execute(
                """insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, root_task_id, scope, purpose, title)
                   values (%s, %s, %s, %s, 'widget', 1, %s, %s, 'widget', 'Board refresh')""",
                (task_id, space_id, epoch, body.viewer, task_id, [TOOL]),
            )
            if not body.preview:
                conn.execute(
                    """insert into widget_result (widget_id, task_id, reading_at, tried_at) select w, %s, now(), now() from unnest(%s::text[]) as w
                       on conflict (widget_id) do update set task_id = excluded.task_id, reading_at = now(), tried_at = now()""",
                    (task_id, [k for k, _spec in reads]),
                )
            server, _dot, tool = TOOL.partition(".")
            return {
                "task_id": task_id,
                "reads": [
                    {"key": k, "server": server, "tool": tool, "args": s.args(now)}
                    for k, s in reads
                    if s.query
                ],
            }

    @router.post("/v1/widget-reads/{task_id}/done")
    def done(task_id: str, body: ReadsDoneIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            task = conn.execute(
                "select * from task where task_id = %s and purpose = 'widget' for update", (task_id,)
            ).fetchone()
            if not task:
                raise HTTPException(404, "unknown widget read")
            if task["status"] != "running":
                raise HTTPException(409, f"this read is {task['status']}")
            read = {
                r["label_id"]
                for r in conn.execute(
                    "select distinct label_id from read_log where root_task_id = %s", (task_id,)
                ).fetchall()
            }
            for r in body.results:
                if r.key == PREVIEW:
                    continue
                if r.error is not None or r.rows is None:
                    conn.execute(
                        """update widget_result set error = %s, reading_at = null, tried_at = now(),
                                  rows = case when %s then null else rows end, fetched_at = case when %s then null else fetched_at end
                           where widget_id = %s and task_id = %s""",
                        (
                            (r.error or "the data source sent nothing back")[:300],
                            r.denied,
                            r.denied,
                            r.key,
                            task_id,
                        ),
                    )
                    continue
                labels = set(r.label_ids)
                if not labels <= read:
                    raise HTTPException(422, "this answer names labels its task never read")
                conn.execute(
                    """update widget_result set rows = %s, label_ids = %s, epoch = %s, error = null, reading_at = null,
                              fetched_at = now(), tried_at = now()
                       where widget_id = %s and task_id = %s""",
                    (json.dumps(_stored_rows(r.rows)), sorted(labels or read), task["epoch"], r.key, task_id),
                )
            conn.execute("update widget_result set reading_at = null where task_id = %s", (task_id,))
            ok = any(r.error is None for r in body.results)
            conn.execute(
                "update task set status = %s, ended_at = now() where task_id = %s",
                ("done" if ok else "failed", task_id),
            )
            return {"ok": True}

    return router
