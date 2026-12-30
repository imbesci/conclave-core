"""What people save on a page: everybody who can open it can change it, under their own name."""

from __future__ import annotations

import pytest
from conftest import CoreFactory, ok
from test_shared_pages import World


class Items(World):
    def __init__(self, cf: CoreFactory) -> None:
        super().__init__(cf)
        self.page = self.publish()

    def save(self, who: str, key: str, value=None, **more):
        return self.s.post(f"/v1/pages/{self.page}/items", json={"actor": who, "key": key, "value": value, **more})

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
    # Whoever checks the page sees what is on it, and changes nothing.
    assert list(w.seen(w.cat, share_id=share["share_id"])) == ["a"] and w.save(w.cat, "a", 3).status_code == 404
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
    ok(w.s.post(f"/v1/spaces/{w.room}/pages", json={"actor": w.ana, "title": "Two", "html": "<p>2</p>", "page_id": w.page}), 201)
    assert w.seen(w.ben) == {"a": (1, w.ben)}


def test_limits_and_secrets(w, monkeypatch):
    from session_svc import page_items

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
    page = ok(w.s.post(f"/v1/spaces/{w.room}/pages", json={"actor": w.ana, "title": "T", "html": "<script>conclave.store.list()</script>"}), 201)["page_id"]
    share = ok(w.ask(page, "firm"), 201)
    assert ok(w.get(page, w.cat, share_id=share["share_id"]))["saves"] is True
    ok(w.decide(share, w.cat, allow=False))
