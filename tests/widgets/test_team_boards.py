"""Team boards: every version is checked, everybody reads with their own access, and nobody keeps what was taken back."""

from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok
from tests.widgets.test_widget_shares import SPEC, World


class Boards(World):
    def __init__(self, cf: CoreFactory) -> None:
        super().__init__(cf)
        self.second = self.new("Second")

    def new(self, title: str, who: str | None = None) -> str:
        return ok(
            self.s.post("/v1/widgets", json={"actor": who or self.ana, "title": title, "spec": SPEC}), 201
        )["widget_id"]

    def ask(
        self,
        *widgets: str,
        board: str = "",
        title: str = "Credit desk",
        to: tuple[str, ...] = (),
        who: str | None = None,
    ):
        return self.s.post(
            f"/v1/boards{'/' + board if board else ''}",
            json={
                "actor": who or self.ana,
                "title": title,
                "widget_ids": list(widgets or (self.widget, self.second)),
                "targets": list(to or (f"group:{self.team}",)),
            },
        )

    def live(self, *widgets: str, **over) -> str:
        share = ok(self.ask(*widgets, **over), 201)
        ok(self.decide(share, self.cat))
        return share["board_id"]

    def open(self, board: str, who: str):
        return self.s.get(f"/v1/boards/{board}", params={"viewer": who})

    def tabs(self, who: str) -> list[tuple[str, bool]]:
        return [(b["title"], b["live"]) for b in ok(self.s.get("/v1/boards", params={"viewer": who}))]

    def titles(self, board: str, who: str) -> list[str]:
        return [x["title"] for x in ok(self.open(board, who))["widgets"]]


@pytest.fixture
def w(cf) -> Boards:
    return Boards(cf)


def test_a_board_opens_for_its_team_once_it_is_checked(w):
    share = ok(w.ask(), 201)
    board = share["board_id"]
    assert (
        w.tabs(w.ana) == [("Credit desk", False)]
        and w.tabs(w.ben) == []
        and w.open(board, w.ben).status_code == 404
    )
    assert ok(w.open(board, w.ana))["waiting"]["share_id"] == share["share_id"]
    assert share["share_id"] in w.to_check(w.cat) and w.decide(share, w.ana).status_code == 403
    assert w.told(w.cat, "widget.approval_requested")[0]["title"].startswith("Check a board")
    ok(w.decide(share, w.cat))
    assert (
        w.tabs(w.ben) == [("Credit desk", True)]
        and w.tabs(w.eve) == []
        and w.open(board, w.eve).status_code == 404
    )
    got = ok(w.open(board, w.ben))
    assert (
        [x["title"] for x in got["widgets"]] == ["Falcon", "Second"]
        and got["share_id"] is None
        and got["targets"] == []
    )
    assert all(x["rows"] is None and x["due"] for x in got["widgets"])
    assert w.mine(w.ben) == [], "a board isn't offered as a widget"
    assert w.s.post(f"/v1/widget-shares/{share['share_id']}/add", json={"actor": w.ben}).status_code == 404
    assert "Falcon" not in [x["title"] for x in ok(w.s.get("/v1/board", params={"viewer": w.ben}))["widgets"]]


def test_everybody_reads_a_board_with_their_own_access(w):
    board = w.live()
    ids = {who: [x["widget_id"] for x in ok(w.open(board, who))["widgets"]] for who in (w.ana, w.ben, w.dan)}
    assert len({i for some in ids.values() for i in some}) == 6 and ids[w.ben] == [
        x["widget_id"] for x in ok(w.open(board, w.ben))["widgets"]
    ]
    begin = lambda who, some: ok(w.s.post("/v1/widget-reads", json={"viewer": who, "widget_ids": some}))
    assert begin(w.dan, ids[w.ben])["reads"] == [], "somebody else's copies"
    read = begin(w.ben, ids[w.ben])
    assert [r["key"] for r in read["reads"]] == ids[w.ben]
    assert (
        w.cf.sql("select requested_by from task where task_id = %s", read["task_id"])[0]["requested_by"]
        == w.ben
    )
    ok(
        w.s.post(
            f"/v1/widget-reads/{read['task_id']}/done",
            json={"results": [{"key": ids[w.ben][0], "rows": [{"sector": "A", "total": 1}]}]},
        )
    )
    assert ok(w.open(board, w.ben))["widgets"][0]["rows"] == [{"sector": "A", "total": 1}]
    assert ok(w.open(board, w.ana))["widgets"][0]["rows"] is None
    everything = ok(w.s.post("/v1/widget-reads", json={"viewer": w.dan}))["reads"]
    assert not {r["key"] for r in everything} & set(ids[w.dan]), "their own Home doesn't read the boards"


def test_copies_can_be_kept_but_not_changed(w):
    board = w.live()
    first = ok(w.open(board, w.ben))["widgets"][0]["widget_id"]
    assert w.s.patch(f"/v1/widgets/{first}", json={"actor": w.ben, "title": "x"}).status_code == 404
    assert w.s.delete(f"/v1/widgets/{first}", params={"actor": w.ben}).status_code == 404
    assert (
        w.s.post(
            f"/v1/widgets/{first}/shares", json={"actor": w.ben, "kind": "layout", "targets": ["firm"]}
        ).status_code
        == 404
    )
    keep = lambda who: w.s.post(f"/v1/boards/{board}/widgets/{first}/add", json={"actor": who})
    assert keep(w.dan).status_code == 404 and keep(w.eve).status_code == 404
    mine = ok(keep(w.ben), 201)["widget_id"]
    ok(w.s.patch(f"/v1/widgets/{mine}", json={"actor": w.ben, "title": "My Falcon"}))
    assert w.titles(board, w.ben) == ["Falcon", "Second"]


def test_a_new_version_waits_while_the_old_one_stays(w):
    board = w.live()
    old = ok(w.open(board, w.ben))["widgets"][0]["widget_id"]
    ok(w.s.patch(f"/v1/widgets/{w.widget}", json={"actor": w.ana, "title": "Changed"}))
    assert w.ask(board=board, who=w.ben).status_code == 404
    third = w.new("Third")
    ok(w.s.delete(f"/v1/widgets/{w.second}", params={"actor": w.ana}))
    share = ok(w.ask(third, w.widget, w.second, board=board, title="Credit", to=(f"user:{w.ben}",)), 201)
    assert w.ask(third, board=board).status_code == 409, "one change at a time"
    assert w.titles(board, w.dan) == ["Falcon", "Second"]
    (check,) = [
        s
        for s in ok(w.s.get("/v1/widget-shares/to-check", params={"viewer": w.cat}))
        if s["share_id"] == share["share_id"]
    ]
    assert [x["title"] for x in check["replaces"]["content"]["widgets"]] == ["Falcon", "Second"]
    ok(w.decide(share, w.cat))
    assert (
        w.titles(board, w.ben) == ["Third", "Changed", "Second"] and w.open(board, w.dan).status_code == 404
    )
    assert w.cf.sql("select 1 from widget where widget_id = %s", old) == [], (
        "the old copies and their answers are gone"
    )
    assert [n["link"] for n in w.told(w.ben, "widget.shared")] == [f"/board/{board}"]


def test_stopping_a_board_closes_it_and_the_change_that_waits(w):
    board = w.live()
    ids = [x["widget_id"] for x in ok(w.open(board, w.ben))["widgets"]]
    waiting = ok(w.ask(board=board, title="Next"), 201)
    live = ok(w.open(board, w.ana))["share_id"]
    end = lambda who: w.s.post(f"/v1/widget-shares/{live}/end", json={"actor": who})
    assert end(w.ben).status_code == 404
    ok(end(w.ana))
    assert w.decide(waiting, w.cat).status_code == 409 and w.tabs(w.ana) == w.tabs(w.ben) == []
    assert ok(w.s.post("/v1/widget-reads", json={"viewer": w.ben, "widget_ids": ids}))["reads"] == []
    assert w.cf.sql("select 1 from widget where widget_id = any(%s)", ids) == []


def test_leaving_the_team_closes_the_board(w):
    board = w.live()
    ids = [x["widget_id"] for x in ok(w.open(board, w.dan))["widgets"]]
    w.cf.sql("delete from principal_group where principal_id = %s and group_id = %s", w.dan, w.team)
    assert w.open(board, w.dan).status_code == 404 and w.tabs(w.dan) == []
    assert (
        ok(w.s.post("/v1/widget-reads", json={"viewer": w.dan, "widget_ids": ids, "force": True}))["reads"]
        == []
    )


def test_a_widget_from_restricted_reads_is_left_out_for_others(w):
    w.cf.sql("update widget set label_ids = %s where widget_id = %s", [w.label], w.widget)
    board = w.live()
    assert w.titles(board, w.ben) == ["Falcon", "Second"]
    got = ok(w.open(board, w.dan))
    assert [x["title"] for x in got["widgets"]] == ["Second"] and got["left_out"] == 1


def test_what_can_not_go_on_a_board(w):
    inbox = next(
        x["widget_id"]
        for x in ok(w.s.get("/v1/board", params={"viewer": w.ana}))["widgets"]
        if x["spec"]["type"] == "inbox"
    )
    assert w.ask(inbox).status_code == 422
    assert w.ask(w.new("Ben's", w.ben)).status_code == 404 and w.ask("wg_nope").status_code == 404
    assert w.ask(to=(f"group:{w.cf.group('other')}",)).status_code == 422
    assert w.ask(title="  ").status_code == 422 and w.ask(board="tb_nope").status_code == 404


def test_whoever_checks_a_change_is_not_shown_what_they_may_not_read(w):
    gus = w.cf.principal("gus", groups=[w.team])
    w.cf.role(gus, "platform_admin")
    w.cf.sql("update widget set label_ids = %s where widget_id = %s", [w.label], w.widget)
    board = w.live()
    share = ok(w.ask(w.second, board=board), 201)
    was = lambda who: next(
        s
        for s in ok(w.s.get("/v1/widget-shares/to-check", params={"viewer": who}))
        if s["share_id"] == share["share_id"]
    )["replaces"]
    assert ([x["title"] for x in was(gus)["content"]["widgets"]], was(gus)["hidden"]) == (["Second"], 1)
    assert ([x["title"] for x in was(w.cat)["content"]["widgets"]], was(w.cat)["hidden"]) == (
        ["Falcon", "Second"],
        0,
    )


def test_a_declined_first_version_links_home_and_a_declined_change_to_the_board(w):
    first = ok(w.ask(title="First"), 201)
    ok(w.decide(first, w.cat, allow=False))
    board = w.live(title="Live")
    ok(w.decide(ok(w.ask(board=board, title="Change"), 201), w.cat, allow=False))
    links = {n["title"].rsplit(": ", 1)[1]: n["link"] for n in w.told(w.ana, "approval.decided")}
    assert (links["First"], links["Live"], links["Change"]) == (
        "/board",
        f"/board/{board}",
        f"/board/{board}",
    )


def test_stopping_and_approving_a_board_at_once(w):
    from concurrent.futures import ThreadPoolExecutor

    for _ in range(8):
        board = w.live()
        live = ok(w.open(board, w.ana))["share_id"]
        change = ok(w.ask(board=board), 201)
        with ThreadPoolExecutor(2) as pool:
            stop = pool.submit(w.s.post, f"/v1/widget-shares/{live}/end", json={"actor": w.ana})
            allow = pool.submit(w.decide, change, w.cat)
        codes = (stop.result().status_code, allow.result().status_code)
        assert codes in ((200, 409), (409, 200)), codes
        if codes[1] == 200:
            ok(w.s.post(f"/v1/widget-shares/{change['share_id']}/end", json={"actor": w.ana}))
