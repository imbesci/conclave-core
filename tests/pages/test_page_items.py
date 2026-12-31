"""What people save on a page: everybody who can open it can change it, under their own name."""

from __future__ import annotations

import os

import psycopg
import pytest
from psycopg.rows import dict_row

from tests.conftest import CoreFactory, ok
from tests.pages.test_shared_pages import World


class Items(World):
    def __init__(self, cf: CoreFactory) -> None:
        super().__init__(cf)
        self.page = self.publish()

    def save(self, who: str, key: str, value=None, **more):
        return self.s.post(
            f"/v1/pages/{self.page}/items", json={"actor": who, "key": key, "value": value, **more}
        )

    def list(self, who: str, **params):
        return self.s.get(f"/v1/pages/{self.page}/items", params={"viewer": who, **params})

    def seen(self, who: str, **params) -> dict:
        return {i["key"]: (i["value"], i["by"]) for i in ok(self.list(who, **params))["items"]}


@pytest.fixture
def w(cf) -> Items:
    return Items(cf)


def test_everybody_who_can_open_a_page_can_change_what_is_on_it(w):
    ok(w.save(w.ana, "task/1", {"text": "Call", "done": False}))
    ok(w.save(w.ben, "task/1", {"text": "Call", "done": True}))
    ok(w.save(w.ben, "task/2", "Write"))
    assert w.seen(w.ana) == {"task/1": ({"text": "Call", "done": True}, w.ben), "task/2": ("Write", w.ben)}
    ok(w.save(w.ana, "task/2"))
    assert list(w.seen(w.ben)) == ["task/1"]
    assert ok(w.list(w.ben))["me"]["id"] == w.ben
    for falsy in (False, 0, "", []):
        ok(w.save(w.ana, "small", falsy))
        assert w.seen(w.ben)["small"] == (falsy, w.ana)


def test_who_can_not_open_it_can_not_read_or_save(w):
    ok(w.save(w.ana, "a", 1))
    assert w.list(w.dan).status_code == w.save(w.dan, "a", 2).status_code == 404
    share = ok(w.ask(w.page, f"user:{w.dan}"), 201)
    assert w.list(w.dan).status_code == 404
    assert (
        list(w.seen(w.cat, share_id=share["share_id"])) == ["a"] and w.save(w.cat, "a", 3).status_code == 404
    )
    assert w.list(w.dan, share_id=share["share_id"]).status_code == 404
    ok(w.decide(share, w.cat))
    ok(w.save(w.dan, "a", 2))
    assert w.seen(w.ana) == {"a": (2, w.dan)}
    ok(w.s.post(f"/v1/page-shares/{share['share_id']}/end", json={"actor": w.ana}))
    assert w.list(w.dan).status_code == 404 and w.seen(w.ana) == {"a": (2, w.dan)}


def test_private_items_are_for_one_person(w):
    ok(w.save(w.ana, "note", "mine", mine=True))
    ok(w.save(w.ben, "note", "his", mine=True))
    ok(w.save(w.ben, "note", "all"))
    assert sorted(i["value"] for i in ok(w.list(w.ana))["items"]) == ["all", "mine"]
    ok(w.save(w.ana, "note", mine=True))
    assert sorted(i["value"] for i in ok(w.list(w.ben))["items"]) == ["all", "his"]


def test_only_changes_are_sent_again(w):
    ok(w.save(w.ana, "a", 1))
    rev = ok(w.list(w.ben))["rev"]
    assert ok(w.list(w.ben, since=rev))["items"] is None
    ok(w.save(w.ana, "a", 1, mine=True))
    assert ok(w.list(w.ben, since=rev))["items"] is None, "somebody's private item is no news to others"
    ok(w.save(w.ana, "a"))
    after = ok(w.list(w.ben, since=rev))
    assert after["items"] == [] and after["rev"] > rev


def test_a_new_version_keeps_what_was_saved(w):
    ok(w.save(w.ben, "a", 1))
    ok(
        w.s.post(
            f"/v1/spaces/{w.room}/pages",
            json={"actor": w.ana, "title": "Two", "html": "<p>2</p>", "page_id": w.page},
        ),
        201,
    )
    assert w.seen(w.ben) == {"a": (1, w.ben)}


def test_limits_and_secrets(w, monkeypatch):
    from session_svc.pages import saved_items as page_items

    assert w.save(w.ana, "a", "x" * 50_001).status_code == 413 and w.save(w.ana, " ", 1).status_code == 422
    assert w.save(w.ana, "a", "nul \x00").status_code == 400
    assert w.save(w.ana, "a", {"note": "key AKIAIOSFODNN7EXAMPLE"}).status_code == 400
    monkeypatch.setattr(page_items, "MAX_ITEMS", 1)
    ok(w.save(w.ana, "a", 1))
    assert w.save(w.ana, "b", 1).status_code == 409
    ok(w.save(w.ana, "a", 2))
    ok(w.s.patch(f"/v1/pages/{w.page}", json={"actor": w.ana, "archived": True}))
    assert w.save(w.ana, "a", 3).status_code == 409 and w.list(w.ben).status_code == 404


def test_whoever_checks_a_page_is_told_that_people_can_save_on_it(w):
    plain = ok(w.ask(w.page, "firm"), 201)
    assert ok(w.get(w.page, w.cat, share_id=plain["share_id"]))["saves"] is False
    page = ok(
        w.s.post(
            f"/v1/spaces/{w.room}/pages",
            json={"actor": w.ana, "title": "T", "html": "<script>conclave.store.list()</script>"},
        ),
        201,
    )["page_id"]
    share = ok(w.ask(page, "firm"), 201)
    assert ok(w.get(page, w.cat, share_id=share["share_id"]))["saves"] is True
    ok(w.decide(share, w.cat, allow=False))


def test_saving_can_be_turned_off_on_its_own(w, db_sql):
    from session_svc.features.evaluation import disabled_tools_for_task, globally_disabled_feature_tools

    html = "<script>conclave.store.list()</script>"
    page = ok(w.s.post(f"/v1/spaces/{w.room}/pages", json={"actor": w.ana, "title": "T", "html": html}), 201)[
        "page_id"
    ]
    ok(w.save(w.ana, "a", 1))

    def told() -> tuple[bool, bool]:
        out = ok(w.get(page, w.ana))
        return out["store"], out["saves"]

    def blocked(who: str) -> tuple[bool, bool]:
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            for_task = disabled_tools_for_task(conn, {"requested_by": who, "space_id": w.room}, None)
            return "pages.store" in for_task, "pages.store" in globally_disabled_feature_tools(conn)

    assert told() == (True, False) and blocked(w.ana) == (False, False)
    db_sql("update feature_flag set kill_switched = true where feature_key = 'pages.store'")
    try:
        assert w.list(w.ana).status_code == w.save(w.ana, "a", 2).status_code == 403
        assert told() == (False, True) and w.open(page, w.ana).status_code == 200, (
            "the page itself still opens"
        )
        assert blocked(w.ana) == (True, True)
    finally:
        db_sql("update feature_flag set kill_switched = false where feature_key = 'pages.store'")
    db_sql(
        """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
           values ('r_store', 'pages.store', 'space', %s, 'deny', 'admin')""",
        w.room,
    )
    try:
        assert w.list(w.ben).status_code == 403 and blocked(w.ana) == (True, False)
    finally:
        db_sql("delete from feature_flag_rule where rule_id = 'r_store'")
    assert w.seen(w.ben) == {"a": (1, w.ana)}, "what was saved is still there"
    db_sql("update feature_flag set kill_switched = true where feature_key = 'pages'")
    try:
        assert w.list(w.ana).status_code == 403 and blocked(w.ana) == (True, True)
    finally:
        db_sql("update feature_flag set kill_switched = false where feature_key = 'pages'")


def test_what_may_not_leave_the_session_is_not_shared_with_the_page(w):
    code = w.cf.uid("TITANX").upper()
    group = {
        "group_id": w.cf.group("titan", allow_release=False),
        "display_name": "Titan",
        "allow_release": False,
    }
    for who in (w.ana, w.ben):
        w.cf.sql(
            "insert into principal_group (principal_id, group_id) values (%s, %s)", who, group["group_id"]
        )
    ok(w.save(w.ben, "bid", f"PROJECT {code} is 42"))
    ok(w.save(w.ben, "mine", f"PROJECT {code}", mine=True))
    ok(w.s.post("/v1/groups", json={**group, "dlp_patterns": [code]}))
    try:
        res = w.ask(w.page, f"user:{w.dan}")
        assert res.status_code == 409 and "may not leave its session" in res.text and code not in res.text
        ok(w.save(w.ana, "bid"))
        share = ok(w.ask(w.page, f"user:{w.dan}"), 201)
        assert w.save(w.ben, "bid", f"PROJECT {code}").status_code == 403, "from when it is asked"
        w.cf.sql(
            "update shared_page_item set value = to_jsonb(%s::text) where page_id = %s and key = 'bid'",
            code,
            w.page,
        )
        assert w.decide(share, w.cat).status_code == 409, "and once more when it is decided"
        assert w.list(w.dan).status_code == 404
        ok(w.decide(share, w.cat, allow=False))
    finally:
        ok(w.s.post("/v1/groups", json={**group, "dlp_patterns": []}))


def test_a_page_goes_on_after_its_session_closes_and_stops_on_legal_hold(w):
    ok(w.save(w.ana, "a", 1))
    ok(w.s.post(f"/v1/spaces/{w.room}/close", json={"actor": w.ana}))
    ok(w.save(w.ben, "a", 2))
    assert ok(w.get(w.page, w.ben))["frozen"] is False
    hold = lambda on: ok(
        w.s.put(
            f"/v1/closed-rooms/{w.room}/hold",
            json={"actor": w.cat, "held": on, "reason": "Inquiry" if on else ""},
        )
    )
    w.cf.role(w.cat, "compliance_admin")
    hold(True)
    assert ok(w.get(w.page, w.ben))["frozen"] is True
    for res in (w.save(w.ben, "a"), w.save(w.ben, "b", 2), w.save(w.ben, "c", 1, mine=True)):
        assert res.status_code == 409 and "hold" not in res.text, "why is for Compliance to know"
    assert w.seen(w.ana) == {"a": (2, w.ben)}
    hold(False)
    ok(w.save(w.ana, "a", 3))


def test_removing_makes_room_and_nobody_fills_the_page_for_others(w, monkeypatch):
    from session_svc.pages import saved_items as page_items

    monkeypatch.setattr(page_items, "MAX_ITEMS", 2)
    for key in ("a", "b"):
        ok(w.save(w.ana, key, 1))
        ok(w.save(w.ben, key, 1, mine=True))
    assert w.save(w.ana, "c", 1).status_code == w.save(w.ben, "c", 1, mine=True).status_code == 409
    ok(w.save(w.ana, "a"))
    ok(w.save(w.ana, "c", 1))
    ok(w.save(w.ana, "a", 1, mine=True))


def test_a_page_left_open_hears_of_a_removal_however_late(w):
    ok(w.save(w.ana, "a", 1))
    ok(w.save(w.ana, "b", 1))
    rev = ok(w.list(w.ben))["rev"]
    ok(w.save(w.ana, "b"))
    w.cf.sql("update shared_page_item set updated_at = now() - interval '2 days' where page_id = %s", w.page)
    ok(w.save(w.ana, "note", 1, mine=True))
    assert [i["key"] for i in ok(w.list(w.ben, since=rev))["items"]] == ["a"]
    ok(w.save(w.ana, "c", 1))
    left = w.cf.sql(
        "select key from shared_page_item where page_id = %s and private_to = '' order by key", w.page
    )
    assert [r["key"] for r in left] == ["a", "c"], (
        "it is cleared away with the next change that everybody sees"
    )


def test_saving_is_noticed_however_the_code_writes_it(w):
    html = "<script>const {store} = conclave; store.list()</script>"
    page = ok(w.s.post(f"/v1/spaces/{w.room}/pages", json={"actor": w.ana, "title": "T", "html": html}), 201)[
        "page_id"
    ]
    share = ok(w.ask(page, "firm"), 201)
    assert ok(w.get(page, w.cat, share_id=share["share_id"]))["saves"] is True
    ok(w.decide(share, w.cat, allow=False))
