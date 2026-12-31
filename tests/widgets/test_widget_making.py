"""Widgets made from an answer, and by an agent."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest
from session_svc.widgets.making.drafting import draft_from
from session_svc.widgets.making.field_checks import CantKeep

from tests.conftest import CoreFactory, ok

TODAY = datetime(2026, 12, 30, 15, 0, tzinfo=UTC)
TOTAL = {"name": "total_exp", "op": "sum", "field": "exposure"}
LIMIT = {"name": "total_lim", "op": "sum", "field": "limit"}
USED = {"name": "utilization", "numerator": "total_exp", "denominator": "total_lim"}
BY_SECTOR = {"kind": "exposure", "measures": [TOTAL], "group_by": ["sector"], "limit": 50}


def draft(rows: int = 3, **query) -> dict:
    return draft_from(
        {"query": {"kind": "exposure", "measures": [TOTAL], "limit": 50, **query}, "rows": [{}] * rows}, TODAY
    )


def test_the_shape_of_an_answer_picks_the_block():
    assert (
        (d := draft())["spec"]["block"] == "number"
        and d["title"] == "Exposure"
        and d["size"] == "s"
        and d["notes"] == []
    )
    assert (d := draft(group_by=["sector"]))["spec"]["block"] == "bar" and d["title"] == "Exposure by sector"
    assert draft(rows=30, group_by=["issuer"])["spec"]["block"] == "table"
    used = draft(measures=[TOTAL, LIMIT], ratios=[USED])
    assert (used["spec"]["block"], used["spec"]["value"], used["spec"]["percent"]) == (
        "number",
        "utilization",
        ["utilization"],
    )
    both = draft(
        measures=[TOTAL, LIMIT],
        group_by=["sector", "rating"],
        sort_by=[{"field": "total_lim", "direction": "desc"}],
    )
    assert both["spec"]["block"] == "table" and both["title"] == "Limit by sector and rating"
    assert draft(measures=[{"name": "n", "op": "count"}])["title"] == "Exposures"


def test_dates_become_relative_and_it_says_so():
    line = draft(series_by="month", start_date="2026-06-30", end_date="2026-12-30")
    assert (
        line["spec"]["block"] == "line" and line["spec"]["query"]["last_days"] == 183 and line["notes"] == []
    )
    past = draft(series_by="month", start_date="2025-01-01", end_date="2025-12-31")
    assert past["spec"]["query"]["last_days"] == 364 and "2025-12-31" in past["notes"][0]
    assert draft(as_of="2026-12-30")["notes"] == [] and "2026-09-30" in draft(as_of="2026-09-30")["notes"][0]
    since = draft(as_of="2026-09-30", compare_to="2026-08-31")
    assert since["spec"]["query"]["compare_days"] == 30 and "as_of" not in since["spec"]["query"]


def test_a_ratio_times_100_becomes_a_share():
    got = draft(measures=[TOTAL, LIMIT], ratios=[{**USED, "name": "pct", "multiply_by": 100}])["spec"]
    assert got["query"]["ratios"] == [{**USED, "name": "pct"}] and got["percent"] == ["pct"]


@pytest.mark.parametrize(
    "query",
    [
        {"group_by": ["sector", "rating", "issuer"]},
        {"filters": [{"field": "record_id", "op": "eq", "value": "x"}]},
        {"measures": [TOTAL, LIMIT], "ratios": [{**USED, "multiply_by": 10_000}]},
        {"compare_to": "2027-02-01"},
    ],
)
def test_what_does_not_fit_says_why(query):
    with pytest.raises(CantKeep, match=r"^[A-Z].*\.$"):
        draft(**query)


class World:
    """Ana may read `credit`; Ben may not. Her agent has asked the warehouse a question."""

    def __init__(self, cf: CoreFactory) -> None:
        self.cf, self.s = cf, cf.s
        self.credit = cf.group("credit")
        self.ana, self.ben = cf.principal("ana", groups=[self.credit]), cf.principal("ben")
        self.label = cf.label([self.credit])
        self.role = cf.uid("widgeter").replace("-", "_")
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={
                    "role": self.role,
                    "version": 1,
                    "tools": ["widgets.*", "store1.query"],
                    "description": "t",
                },
            )
        )
        self.own = cf.space(self.ana, kind="personal", name="Ana")
        self.shared = cf.space(self.ana, [self.ben], kind="private", name="Both")
        self.task = cf.task(self.own, self.ana, role=self.role)["task_id"]

    def reads(
        self, task: str, query: dict | None = BY_SECTOR, ref: str = "query:exposure:1", **evidence
    ) -> None:
        ev = {
            "kind": "sql_aggregate",
            "title": "Exposures by sector",
            "plain_query": "Exposures.",
            "rows": [{"sector": "Energy"}],
            **evidence,
        }
        ok(
            self.s.post(
                f"/v1/tasks/{task}/reads",
                json={
                    "server": "store1",
                    "items": [
                        {
                            "label_id": self.label,
                            "object_ref": ref,
                            "evidence": {**ev, **({"query": query} if query else {})},
                        }
                    ],
                },
            )
        )

    def drafts(self, who: str, **body):
        return self.s.post("/v1/widget-drafts", json={"viewer": who, **body})

    def add(self, task: str | None = None, **over):
        body = {
            "title": "Sectors",
            "block": "bar",
            "query": {k: v for k, v in BY_SECTOR.items() if k != "limit"},
            **over,
        }
        return self.s.post(f"/v1/tasks/{task or self.task}/widgets", json=body)

    def board(self, who: str | None = None) -> dict[str, dict]:
        return {
            x["widget_id"]: x
            for x in ok(self.s.get("/v1/board", params={"viewer": who or self.ana}))["widgets"]
        }


@pytest.fixture
def w(cf) -> World:
    return World(cf)


def test_an_answers_questions_become_drafts_for_whoever_may_open_its_sources(w):
    w.reads(w.task)
    w.reads(w.task, None, "query:exposure:2")
    w.reads(w.task, {**BY_SECTOR, "group_by": ["sector", "rating", "issuer"]}, "query:exposure:3")
    sources = {x["object_ref"]: x.get("widget") for x in ok(w.s.get(f"/v1/tasks/{w.task}/sources"))}
    assert sources == {"query:exposure:1": True, "query:exposure:2": None, "query:exposure:3": True}
    first, third = ok(w.drafts(w.ana, task_id=w.task))["drafts"]
    assert (
        first["title"] == "Exposure by sector"
        and first["object_ref"] == "query:exposure:1"
        and "problem" not in first
    )
    assert "more than two" in third["problem"] and "spec" not in third
    body = {"actor": w.ana, **{k: first[k] for k in ("title", "spec", "size", "refresh_minutes")}}
    made = ok(w.s.post("/v1/widgets", json=body), 201)["widget_id"]
    assert w.board()[made]["spec"]["query"]["group_by"] == ["sector"]
    (old,) = ok(w.drafts(w.ana, task_id=w.task, object_ref="query:exposure:2"))["drafts"]
    assert "Ask again" in old["problem"]
    assert w.drafts(w.ben, task_id=w.task, object_ref="query:exposure:1").status_code == 404
    assert ok(w.drafts(w.ben, task_id=w.task)) == {"drafts": []}
    assert w.drafts(w.ana).status_code == 422


def test_a_long_answer_still_says_what_was_asked(w):
    w.reads(w.task, rows=[{"sector": "x" * 100, "total_exp": i} for i in range(400)])
    (got,) = ok(w.drafts(w.ana, task_id=w.task))["drafts"]
    assert got["spec"]["query"]["group_by"] == ["sector"]


def test_an_agent_adds_and_changes_a_widget_of_who_asked(w):
    made = ok(w.add(size="l"), 201)
    assert made["url"] == f"/board#{made['widget_id']}"
    shown = w.board()[made["widget_id"]]
    assert shown["title"] == "Sectors" and shown["size"] == "l" and shown["due"]
    assert shown["spec"]["labels"] == {"total_exp": "Exposure"}
    assert made["widget_id"] not in w.board(w.ben)
    listed = ok(w.s.get(f"/v1/tasks/{w.task}/widgets"))["widgets"]
    assert next(x for x in listed if x["widget_id"] == made["widget_id"])["block"] == "bar"
    change = lambda **body: w.s.post(f"/v1/tasks/{w.task}/widgets/{made['widget_id']}", json=body)
    ok(change(block="donut"))
    ok(change(title="By rating", query={**BY_SECTOR, "measures": [LIMIT], "group_by": ["rating"]}))
    now = w.board()[made["widget_id"]]
    assert (now["title"], now["spec"]["block"], now["size"]) == ("By rating", "donut", "l")
    assert now["spec"]["labels"] == {"total_lim": "Limit"}
    assert change(block="number").status_code == 422, "a number can't be grouped"
    inbox = next(x for x in listed if x["type"] == "inbox")["widget_id"]
    ok(w.s.post(f"/v1/tasks/{w.task}/widgets/{inbox}", json={"size": "l"}))
    assert w.s.post(f"/v1/tasks/{w.task}/widgets/{inbox}", json={"block": "bar"}).status_code == 422


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (
            {"query": {**BY_SECTOR, "measures": [{"name": "t", "op": "sum", "field": "issuer"}]}},
            "Choose from exposure",
        ),
        ({"query": {**BY_SECTOR, "group_by": ["country"]}}, "country"),
        ({"query": {**BY_SECTOR, "sort_by": [{"field": "nope"}]}}, "nope"),
        ({"query": {**BY_SECTOR, "ratios": [USED]}}, "utilization"),
        ({"percent": ["nope"]}, "nope"),
        ({"block": "line"}, "time step"),
    ],
)
def test_an_agent_is_told_what_is_wrong(w, change, why):
    res = w.add(**change)
    assert res.status_code == 422 and why in str(res.json()["detail"])


def test_home_is_private_in_a_shared_session(w):
    shared = w.cf.task(w.shared, w.ana, role=w.role)["task_id"]
    assert w.s.get(f"/v1/tasks/{shared}/widgets").status_code == 403
    mine = ok(w.add(shared), 201)["widget_id"]
    assert mine in w.board() and mine not in w.board(w.ben)
    bens = w.cf.task(w.shared, w.ben, role=w.role)["task_id"]
    assert w.s.post(f"/v1/tasks/{bens}/widgets/{mine}", json={"title": "Mine"}).status_code == 404


def test_a_widget_written_from_restricted_reads_goes_when_the_access_does(w):
    plain = ok(w.add(title="Plain"), 201)["widget_id"]
    w.reads(w.task)
    made = ok(w.add(title="Falcon"), 201)["widget_id"]
    ok(w.s.post("/v1/principals", json={"principal_id": w.ana, "display_name": "Ana", "groups": []}))
    assert plain in w.board() and made not in w.board()
    assert made not in [r["key"] for r in ok(w.s.post("/v1/widget-reads", json={"viewer": w.ana}))["reads"]]


def test_a_line_asks_for_its_newest_points(w):
    query = {"kind": "exposure", "measures": [TOTAL], "series_by": "day", "last_days": 365}
    line = ok(w.add(title="Line", block="line", query=query), 201)["widget_id"]
    args = next(
        r["args"]
        for r in ok(w.s.post("/v1/widget-reads", json={"viewer": w.ana}))["reads"]
        if r["key"] == line
    )
    assert args["limit"] == 200 and args["sort_by"] == [{"field": "period", "direction": "desc"}]
    assert date.fromisoformat(args["start_date"]) >= datetime.now(UTC).date() - timedelta(days=366)


def test_only_with_the_tool_and_the_feature(w):
    ok(
        w.s.post(
            "/v1/agent-definitions",
            json={"role": f"{w.role}2", "version": 1, "tools": ["store1.query"], "description": "t"},
        )
    )
    assert w.add(w.cf.task(w.own, w.ana, role=f"{w.role}2")["task_id"]).status_code == 403
    w.cf.sql("update feature_flag set default_enabled = false where feature_key = 'board'")
    try:
        assert w.add().status_code == 403 and w.drafts(w.ana, task_id=w.task).status_code == 403
    finally:
        w.cf.sql("update feature_flag set default_enabled = true where feature_key = 'board'")
