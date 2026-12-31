"""The board: what a new one holds, how its widgets are read again, and when a stored answer stops being shown."""

from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok

SPEC = {
    "type": "data",
    "block": "bar",
    "value": "total",
    "query": {
        "kind": "exposure",
        "measures": [{"name": "total", "op": "sum", "field": "exposure"}],
        "group_by": ["sector"],
    },
}
ROWS = [{"sector": "Energy", "total": 12.5}, {"sector": "Retail", "total": 3}]


class World:
    """Ana may read `credit`; Ben may not."""

    def __init__(self, cf: CoreFactory) -> None:
        self.cf, self.s = cf, cf.s
        self.credit = cf.group("credit")
        self.ana, self.ben = cf.principal("ana", groups=[self.credit]), cf.principal("ben")
        self.label = cf.label([self.credit])

    def board(self, who: str | None = None) -> list[dict]:
        return ok(self.s.get("/v1/board", params={"viewer": who or self.ana}))["widgets"]

    def add(self, who: str | None = None, **over) -> str:
        body = {"actor": who or self.ana, "title": "Sectors", "spec": SPEC, **over}
        return ok(self.s.post("/v1/widgets", json=body), 201)["widget_id"]

    def only(self, **over) -> str:
        """A board with one widget on it, so a test reads nothing else."""
        self.board()
        self.cf.sql("delete from widget where owner_id = %s", self.ana)
        return self.add(**over)

    def begin(self, who: str | None = None, **body) -> dict:
        return ok(self.s.post("/v1/widget-reads", json={"viewer": who or self.ana, **body}))

    def read(self, task_id: str, label: int | None = None) -> None:
        self.cf.sql(
            "insert into read_log (task_id, root_task_id, label_id, server, object_ref) values (%s, %s, %s, 'store1', 'q')",
            task_id,
            task_id,
            label or self.label,
        )

    def done(self, task_id: str, *results: dict):
        return self.s.post(f"/v1/widget-reads/{task_id}/done", json={"results": list(results)})

    def refreshed(self, widget: str) -> str:
        task = self.begin(force=True)["task_id"]
        self.read(task)
        ok(self.done(task, {"key": widget, "rows": ROWS, "label_ids": [self.label]}))
        return task

    def later(self, seconds: int) -> None:
        self.cf.sql(
            """update widget_result set fetched_at = fetched_at - make_interval(secs => %s), tried_at = tried_at - make_interval(secs => %s),
                       reading_at = reading_at - make_interval(secs => %s)""",
            seconds,
            seconds,
            seconds,
        )


@pytest.fixture
def w(cf) -> World:
    return World(cf)


def test_a_new_board_starts_with_the_defaults_and_an_emptied_one_stays_empty(w):
    first = w.board()
    assert [x["title"] for x in first][:3] == ["For you", "Recent chats", "Total exposure"]
    assert not first[0]["due"] and first[2]["due"]
    assert [x["widget_id"] for x in w.board()] == [x["widget_id"] for x in first]
    for x in first:
        ok(w.s.delete(f"/v1/widgets/{x['widget_id']}", params={"actor": w.ana}))
    assert w.board() == []


def test_every_preset_is_a_valid_widget(w):
    presets = ok(w.s.get("/v1/widget-sources", params={"viewer": w.ana}))["presets"]
    w.board()
    w.cf.sql("delete from widget where owner_id = %s", w.ana)
    for p in presets:
        w.add(title=p["title"], spec=p["spec"], size=p["size"])
    assert len(w.board()) == len(presets)


def test_a_refresh_reads_with_the_owners_access_and_stores_the_answer(w):
    widget = w.only()
    started = w.begin()
    assert started["reads"] == [
        {
            "key": widget,
            "server": "store1",
            "tool": "query",
            "args": {
                "kind": "exposure",
                "limit": 10,
                "group_by": ["sector"],
                "measures": [{"name": "total", "op": "sum", "field": "exposure"}],
            },
        }
    ]
    task = started["task_id"]
    row = w.cf.sql(
        "select space_id, requested_by, purpose, scope, status from task where task_id = %s", task
    )[0]
    assert row == {
        "space_id": f"personal_{w.ana}",
        "requested_by": w.ana,
        "purpose": "widget",
        "scope": ["store1.query"],
        "status": "running",
    }
    assert w.cf.b.post("/v1/task-tokens", json={"task_id": task, "tool": "store1.query"}).status_code == 200
    for other in ("store1.export", "docs.search", "actions.send_email"):
        assert w.cf.b.post("/v1/task-tokens", json={"task_id": task, "tool": other}).status_code == 403
    assert w.begin(force=True) == {"task_id": None, "reads": []}
    w.read(task)
    ok(w.done(task, {"key": widget, "rows": ROWS, "label_ids": [w.label]}))
    (shown,) = w.board()
    assert shown["rows"] == ROWS and shown["fetched_at"] and not shown["due"] and not shown["error"]
    assert w.cf.b.post("/v1/task-tokens", json={"task_id": task, "tool": "store1.query"}).status_code == 403
    assert w.done(task, {"key": widget, "rows": [], "label_ids": []}).status_code == 409
    assert w.begin()["task_id"] is None
    w.later(16 * 60)
    assert w.board()[0]["due"] and w.begin()["task_id"]


def test_an_answer_is_hidden_once_its_owner_may_not_read_what_it_was_made_from(w):
    widget = w.only()
    w.refreshed(widget)
    ok(w.s.post("/v1/principals", json={"principal_id": w.ana, "display_name": "Ana", "groups": []}))
    (shown,) = w.board()
    assert shown["rows"] is None and shown["fetched_at"] is None and shown["due"]


def test_an_answer_can_not_hide_what_it_was_made_from(w):
    widget = w.only()
    task = w.begin()["task_id"]
    w.read(task)
    assert w.done(task, {"key": widget, "rows": ROWS, "label_ids": [w.label, 999_999]}).status_code == 422
    ok(w.done(task, {"key": widget, "rows": ROWS}))
    assert w.cf.sql("select label_ids from widget_result where widget_id = %s", widget)[0]["label_ids"] == [
        w.label
    ]


def test_a_failed_read_keeps_the_last_answer_and_a_refused_one_does_not(w):
    widget = w.only()
    w.refreshed(widget)
    w.later(60)
    ok(w.done(w.begin(force=True)["task_id"], {"key": widget, "error": "The source took too long."}))
    (shown,) = w.board()
    assert shown["rows"] == ROWS and shown["error"] == "The source took too long." and not shown["due"]
    w.later(61)
    assert w.board()[0]["due"]
    task = w.begin()["task_id"]
    ok(w.done(task, {"key": widget, "error": "You can't open this source.", "denied": True}))
    assert w.board()[0]["rows"] is None
    assert w.cf.sql("select status from task where task_id = %s", task)[0]["status"] == "failed"


def test_changing_the_question_drops_the_old_answer_and_one_still_being_read(w):
    widget = w.only()
    w.refreshed(widget)
    ok(w.s.patch(f"/v1/widgets/{widget}", json={"actor": w.ana, "title": "Renamed", "size": "l"}))
    assert w.board()[0]["rows"] == ROWS and w.board()[0]["size"] == "l"
    w.later(60)
    task = w.begin(force=True)["task_id"]
    other = {**SPEC, "query": {**SPEC["query"], "group_by": ["issuer"]}}
    ok(w.s.patch(f"/v1/widgets/{widget}", json={"actor": w.ana, "spec": other}))
    w.read(task)
    ok(w.done(task, {"key": widget, "rows": ROWS, "label_ids": [w.label]}))
    (shown,) = w.board()
    assert shown["rows"] is None and shown["due"] and shown["title"] == "Renamed"


def test_nobody_touches_somebody_elses_widgets(w):
    widget = w.only()
    assert w.s.patch(f"/v1/widgets/{widget}", json={"actor": w.ben, "title": "Mine"}).status_code == 404
    assert w.s.delete(f"/v1/widgets/{widget}", params={"actor": w.ben}).status_code == 404
    ok(w.s.put("/v1/board/order", json={"actor": w.ben, "widget_ids": [widget]}))
    assert widget not in [x["widget_id"] for x in w.board(w.ben)]
    assert w.begin(w.ben, widget_ids=[widget]) == {"task_id": None, "reads": []}


def test_the_order_is_kept_and_a_widget_it_forgot_goes_last(w):
    a = w.only()
    b, c = w.add(title="B"), w.add(title="C")
    ok(w.s.put("/v1/board/order", json={"actor": w.ana, "widget_ids": [c, a, "wg_gone"]}))
    assert [x["widget_id"] for x in w.board()] == [c, a, b]


@pytest.mark.parametrize(
    "change",
    [
        {"block": "number"},
        {"block": "line"},
        {"value": "nope"},
        {"query": None},
        {"script": "alert(1)"},
        {"query": {**SPEC["query"], "kind": "salaries"}},
        {"query": {**SPEC["query"], "limit": 5000}},
        {"query": {**SPEC["query"], "sql": "select 1"}},
        {"labels": {"total": "x" * 61}},
    ],
)
def test_a_recipe_that_makes_no_sense_is_refused(w, change):
    body = {"actor": w.ana, "title": "Bad", "spec": {**SPEC, **change}}
    assert w.s.post("/v1/widgets", json=body).status_code == 422


def test_dates_move_with_the_day(w):
    measures = SPEC["query"]["measures"]
    line = {
        "type": "data",
        "block": "line",
        "query": {"kind": "exposure", "measures": measures, "series_by": "month", "last_days": 90},
    }
    number = {
        "type": "data",
        "block": "number",
        "query": {"kind": "exposure", "measures": measures, "compare_days": 7},
    }
    today = w.cf.sql("select (now() at time zone 'utc')::date as d")[0]["d"]
    args = w.begin(preview=line)["reads"][0]["args"]
    assert (
        today - __import__("datetime").date.fromisoformat(args["start_date"])
    ).days == 90 and "last_days" not in args
    args = w.begin(preview=number)["reads"][0]["args"]
    assert (
        today - __import__("datetime").date.fromisoformat(args["compare_to"])
    ).days == 7 and "compare_days" not in args


def test_a_refresh_leaves_no_trace_in_the_room_list_or_the_event_feed(w):
    widget = w.only()
    room = lambda: next(
        s
        for s in ok(w.s.get("/v1/spaces", params={"principal_id": w.ana}))
        if s["space_id"] == f"personal_{w.ana}"
    )
    w.begin()
    before = room()["last_activity_at"]
    w.later(60)
    task = w.refreshed(widget)
    assert room()["last_activity_at"] == before and room()["active_tasks"] == 0
    assert w.cf.sql("select count(*)::int as n from domain_event where ref_id = %s", task)[0]["n"] == 0


def test_limits(w):
    widget = w.only()
    w.refreshed(widget)
    assert w.begin(force=True)["task_id"] is None
    for _ in range(29):
        w.begin(preview=SPEC)
    assert w.s.post("/v1/widget-reads", json={"viewer": w.ana, "preview": SPEC}).status_code == 429
    for i in range(39):
        w.add(title=f"W{i}")
    assert (
        w.s.post("/v1/widgets", json={"actor": w.ana, "title": "One more", "spec": SPEC}).status_code == 409
    )
    many = [{"sector": "x" * 400, "total": i, "nested": {"a": 1}} for i in range(2000)]
    w.cf.sql("update task set created_at = now() - interval '90 seconds' where requested_by = %s", w.ana)
    w.later(60)
    task = w.begin(widget_ids=[widget], force=True)["task_id"]
    w.read(task)
    ok(w.done(task, {"key": widget, "rows": many, "label_ids": [w.label]}))
    rows = next(x for x in w.board() if x["widget_id"] == widget)["rows"]
    assert 0 < len(rows) <= 400 and "nested" not in rows[0]


def test_turned_off(w):
    w.cf.sql("update feature_flag set default_enabled = false where feature_key = 'board'")
    try:
        assert w.s.get("/v1/board", params={"viewer": w.ana}).status_code == 403
        assert w.s.post("/v1/widget-reads", json={"viewer": w.ana}).status_code == 403
    finally:
        w.cf.sql("update feature_flag set default_enabled = true where feature_key = 'board'")
