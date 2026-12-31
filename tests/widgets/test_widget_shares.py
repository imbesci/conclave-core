"""Sharing a widget: its look goes out at once, the whole of it only after a second person's check, and never any figures."""

from __future__ import annotations

import json

import pytest

from tests.conftest import CoreFactory, ok

SPEC = {
    "type": "data",
    "block": "bar",
    "value": "total",
    "labels": {"total": "Falcon total"},
    "query": {
        "kind": "exposure",
        "measures": [{"name": "total", "op": "sum", "field": "exposure"}],
        "group_by": ["sector"],
        "filters": [{"field": "issuer", "op": "eq", "value": "Falcon"}],
    },
}


class World:
    """Ana, Ben and Cat may read `credit`; Cat checks widgets; Dan is in Ana's team without it; Eve is in neither."""

    def __init__(self, cf: CoreFactory) -> None:
        self.cf, self.s = cf, cf.s
        self.credit, self.team = cf.group("credit"), cf.group("team")
        both = [self.credit, self.team]
        self.ana, self.ben = cf.principal("ana", groups=both), cf.principal("ben", groups=both)
        self.cat = cf.principal("cat", groups=[self.credit])
        self.dan, self.eve = cf.principal("dan", groups=[self.team]), cf.principal("eve")
        cf.role(self.cat, "platform_admin")
        self.label = cf.label([self.credit])
        self.widget = ok(
            self.s.post(
                "/v1/widgets", json={"actor": self.ana, "title": "Falcon", "spec": SPEC, "size": "l"}
            ),
            201,
        )["widget_id"]

    def share(self, kind: str, *targets: str, who: str | None = None, reason: str = ""):
        return self.s.post(
            f"/v1/widgets/{self.widget}/shares",
            json={"actor": who or self.ana, "kind": kind, "targets": list(targets), "reason": reason},
        )

    def decide(self, share: dict, who: str, allow: bool = True, sha: str | None = None):
        return self.s.post(
            f"/v1/widget-shares/{share['share_id']}/decide",
            json={"principal_id": who, "allow": allow, "reviewed_sha256": sha or share["content_sha256"]},
        )

    def mine(self, who: str) -> list[dict]:
        return ok(self.s.get("/v1/widget-shares", params={"viewer": who}))

    def add(self, share: dict, who: str):
        return self.s.post(f"/v1/widget-shares/{share['share_id']}/add", json={"actor": who})

    def told(self, who: str, kind: str) -> list[dict]:
        return self.cf.sql(
            "select title, link, settled from notification where principal_id = %s and kind = %s order by created_at",
            who,
            kind,
        )

    def to_check(self, who: str) -> list[str]:
        return [
            s["share_id"] for s in ok(self.s.get("/v1/inbox", params={"principal_id": who}))["widget_shares"]
        ]


@pytest.fixture
def w(cf) -> World:
    return World(cf)


def test_the_look_goes_out_at_once_and_says_nothing_of_the_data(w):
    share = ok(w.share("layout", f"user:{w.eve}"), 201)
    assert share["status"] == "approved" and share["decided_by"] is None and share["title"] == "Bar chart"
    (got,) = w.mine(w.eve)
    assert got["content"] == {
        "block": "bar",
        "size": "l",
        "refresh_minutes": 15,
        "figures": 1,
        "groups": 1,
        "limit": 10,
        "series_by": None,
        "last_days": None,
        "compare_days": None,
    }
    for word in ("Falcon", "exposure", "sector", "issuer", "total"):
        assert word not in json.dumps(got)
    assert w.told(w.eve, "widget.shared")[0]["link"] == f"/board#{share['share_id']}"
    assert w.told(w.cat, "widget.approval_requested") == []
    assert w.add(share, w.eve).status_code == 404, "there is no question in it to add"


def test_the_whole_widget_needs_a_second_person(w):
    share = ok(w.share("connected", f"user:{w.ben}", f"group:{w.team}", reason="For Monday"), 201)
    assert share["status"] == "pending" and w.mine(w.ben) == [] and w.add(share, w.ben).status_code == 404
    assert {"kind": "widget_share", "id": share["share_id"], "rev": "pending"} in ok(
        w.s.get("/v1/supervised")
    )
    assert share["share_id"] in w.to_check(w.cat) and w.to_check(w.ana) == w.to_check(w.ben) == []
    for who in (w.ana, w.ben, w.dan):
        assert w.decide(share, who).status_code == 403
    assert w.decide(share, w.cat, sha="other").status_code == 409, "what was checked is what goes out"
    assert w.share("connected", f"user:{w.eve}").status_code == 409, "one request at a time"
    ok(w.s.patch(f"/v1/widgets/{w.widget}", json={"actor": w.ana, "title": "Changed"}))
    ok(w.decide(share, w.cat))
    assert (
        share["share_id"] not in w.to_check(w.cat)
        and w.told(w.cat, "widget.approval_requested")[0]["settled"]
    )
    assert len(w.told(w.ben, "widget.shared")) == 1 and w.told(w.dan, "widget.shared") == [], (
        "a team isn't written to one by one"
    )
    assert "shared" in w.told(w.ana, "approval.decided")[0]["title"]
    assert [s["title"] for s in w.mine(w.dan)] == ["Falcon"] and w.mine(w.eve) == []
    new = ok(w.add(share, w.dan), 201)["widget_id"]
    copy = next(
        x for x in ok(w.s.get("/v1/board", params={"viewer": w.dan}))["widgets"] if x["widget_id"] == new
    )
    assert (
        copy["title"] == "Falcon"
        and copy["spec"] == {**SPEC, "query": {**SPEC["query"]}}
        and copy["rows"] is None
    )
    assert w.add(share, w.eve).status_code == 404
    assert w.s.post(f"/v1/widget-shares/{share['share_id']}/end", json={"actor": w.ben}).status_code == 404
    ok(w.s.post(f"/v1/widget-shares/{share['share_id']}/end", json={"actor": w.ana}))
    assert w.mine(w.ben) == [] and w.add(share, w.ben).status_code == 404
    assert new in [x["widget_id"] for x in ok(w.s.get("/v1/board", params={"viewer": w.dan}))["widgets"]]


def test_a_decline_is_told_and_shares_nothing(w):
    share = ok(w.share("connected", "firm"), 201)
    assert ok(w.decide(share, w.cat, allow=False))["status"] == "declined"
    assert w.mine(w.ben) == [] and "not shared" in w.told(w.ana, "approval.decided")[0]["title"]
    assert w.decide(share, w.cat).status_code == 409
    ok(w.share("connected", "firm"), 201)


def test_a_widget_made_from_restricted_reads_stays_with_who_may_read_them(w):
    w.cf.sql("update widget set label_ids = %s where widget_id = %s", [w.label], w.widget)
    assert w.share("connected", f"user:{w.dan}").status_code == 422
    share = ok(w.share("connected", f"group:{w.team}"), 201)
    ok(w.decide(share, w.cat))
    assert len(w.mine(w.ben)) == 1 and w.mine(w.dan) == [] and w.add(share, w.dan).status_code == 404
    new = ok(w.add(share, w.ben), 201)["widget_id"]
    assert w.cf.sql("select label_ids from widget where widget_id = %s", new)[0]["label_ids"] == [w.label]
    assert len(ok(w.share("layout", f"user:{w.dan}"), 201)["share_id"]) and len(w.mine(w.dan)) == 1


def test_who_and_what_can_not_be_shared(w):
    other = w.cf.group("other")
    for target in (f"user:{w.ana}", "user:nobody", f"group:{other}"):
        assert w.share("layout", target).status_code == 422
    assert w.share("layout", f"user:{w.ben}", who=w.ben).status_code == 404
    assert w.share("layout").status_code == 422 and w.share("layout", "room:x").status_code == 422
    inbox = next(
        x
        for x in ok(w.s.get("/v1/board", params={"viewer": w.ana}))["widgets"]
        if x["spec"]["type"] == "inbox"
    )
    w.widget = inbox["widget_id"]
    assert w.share("layout", f"user:{w.ben}").status_code == 422


def test_without_anybody_to_check_it_only_the_look_can_go(w):
    w.cf.sql("update widget set label_ids = %s where widget_id = %s", [w.cf.label([w.team])], w.widget)
    res = w.share("connected", f"user:{w.ben}")
    assert res.status_code == 409 and "look" in res.json()["detail"]
    assert ok(w.s.get(f"/v1/widgets/{w.widget}/shares", params={"viewer": w.ana})) == []


def test_reminders_then_the_end_and_removing_the_widget_ends_it_too(w):
    share = ok(w.share("connected", "firm"), 201)
    sid = share["share_id"]
    tend = lambda i: ok(w.s.post(f"/v1/supervised/widget_share/{i}/tend"))["again_in"]
    assert 23 * 3600 < tend(sid) <= 24 * 3600 + 1
    w.cf.sql("update widget_share set created_at = now() - interval '25 hours' where share_id = %s", sid)
    assert tend(sid) > 0 and len(w.told(w.cat, "widget.approval_requested")) == 2
    w.cf.sql("update widget_share set created_at = now() - interval '169 hours' where share_id = %s", sid)
    assert w.decide(share, w.cat).status_code == 409
    assert (
        w.cf.sql("select status from widget_share where share_id = %s", sid)[0]["status"] == "expired"
        and tend(sid) is None
    )
    again = ok(w.share("connected", "firm"), 201)
    ok(w.s.delete(f"/v1/widgets/{w.widget}", params={"actor": w.ana}))
    assert again["share_id"] not in w.to_check(w.cat) and w.decide(again, w.cat).status_code == 404
    assert all(n["settled"] for n in w.told(w.cat, "widget.approval_requested"))


def test_a_link_finds_a_share_that_the_list_is_too_short_for(w):
    share = ok(w.share("layout", f"user:{w.ben}"), 201)
    w.cf.sql(
        """insert into widget_share (share_id, widget_id, kind, title, content, content_sha256, label_ids, targets, reason, requested_by, stages, status, created_at)
           select share_id || '_' || n, widget_id, kind, title, content, content_sha256, label_ids, targets, reason, requested_by, stages, status,
                  created_at + n * interval '1 second' from widget_share, generate_series(1, 100) n where share_id = %s""",
        share["share_id"],
    )
    assert share["share_id"] not in [s["share_id"] for s in w.mine(w.ben)]
    one = lambda who: ok(w.s.get("/v1/widget-shares", params={"viewer": who, "share_id": share["share_id"]}))
    assert [s["share_id"] for s in one(w.ben)] == [share["share_id"]] and one(w.eve) == []
