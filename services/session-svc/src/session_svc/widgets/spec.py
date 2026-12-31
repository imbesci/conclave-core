from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Literal

from conclave_service import require_caller_roles
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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
