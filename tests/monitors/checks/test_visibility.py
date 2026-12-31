from __future__ import annotations

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    HEADROOM,
    _act,
    _add_member,
    _check,
    _claim,
    _create,
    _get,
    _job,
    _room,
    _told,
)


def test_outsiders_and_late_joiners_cannot_tell_it_exists(w):
    room = _room(w, w["bo"])
    m = _create(w, room, tell="everyone", post_in_room=True)
    _check(w, m, 12.4)
    s, mid = w["s"], m["monitor_id"]
    assert s.get(f"/v1/monitors/{mid}", params={"viewer": w["cy"]}).status_code == 404
    assert s.get("/v1/monitors", params={"viewer": w["cy"]}).json()["monitors"] == []
    assert s.get("/v1/monitors", params={"viewer": w["cy"], "space_id": room}).status_code == 404
    assert s.post(f"/v1/spaces/{room}/monitors", json={**HEADROOM, "created_by": w["cy"]}).status_code == 404
    for action in ("check", "pause", "follow"):
        assert _act(w, mid, action, w["cy"]).status_code == 404
    assert _act(w, mid, "pause", w["bo"]).status_code == 403

    _add_member(w, room, w["dee"])
    assert s.get(f"/v1/monitors/{mid}", params={"viewer": w["dee"]}).status_code == 404
    assert s.get("/v1/monitors", params={"viewer": w["dee"]}).json()["monitors"] == []
    _check(w, m, 9.1, claim=False)
    assert _told(w, w["dee"]) == [] and "fell from 12.4% to 9.1%" in _told(w, w["bo"])[-1]["body"]
    assert not [
        x
        for x in s.get(f"/v1/spaces/{room}/messages", params={"viewer": w["dee"]}).json()
        if "monitor_id" in (x["body"] or {})
    ]
    assert _get(w, mid)["seen_by_everyone"] is False

    ok(_act(w, mid, "share"))
    d = _get(w, mid, w["dee"])
    assert d["seen_by_everyone"] and len(d["history"][0]["points"]) == 1
    assert [a["summary"] for a in d["alerts"]] == [
        "Northwind Logistics: Covenant headroom fell from 12.4% to 9.1% (limit 10%)"
    ] or not d["alerts"]
    _check(w, m, 13, claim=False)
    _check(w, m, 8.5, claim=False)
    assert _told(w, w["dee"])[-1]["body"].endswith("fell from 13% to 8.5% (limit 10%)")
    assert [
        x["body"]["text"]
        for x in s.get(f"/v1/spaces/{room}/messages", params={"viewer": w["dee"]}).json()
        if "monitor_id" in (x["body"] or {})
    ]


def test_an_alert_never_quotes_a_value_from_before_someone_joined(w):
    """The newcomer can see the monitor (it was shared) but not what it read before."""
    room = _room(w, w["bo"])
    m = _create(w, room, tell="everyone")
    _check(w, m, 12.4)
    _add_member(w, room, w["dee"])
    ok(_act(w, m["monitor_id"], "share"))
    assert "history" in (d := _get(w, m["monitor_id"], w["dee"])) and d["history"] == [] and d["latest"] == []
    assert len(_get(w, m["monitor_id"], w["bo"])["history"][0]["points"]) == 1
    _check(w, m, 9.1, claim=False)
    assert (
        _told(w, w["dee"])[-1]["body"]
        == "Northwind Logistics: Covenant headroom is 9.1%, below the 10% limit"
    )


def test_losing_a_label_hides_what_was_read_with_it(w):
    who = w["f"].principal("eve", "Eve", groups=[w["group"]])
    m = _create(w, _room(w, who), name="Labelled")
    _check(w, m, 7.8432197)
    assert _get(w, m["monitor_id"], who)["latest"][0]["shown"] == "7.8432197%"
    ok(
        w["s"].post(
            "/v1/entitlements/events", json={"principal_id": who, "group_id": w["group"], "op": "remove"}
        )
    )
    d = _get(w, m["monitor_id"], who)
    assert (d["latest"], d["history"], d["alerts"], d["checks"], d["last_check"], d["breaches"]) == (
        [],
        [],
        [],
        [],
        None,
        0,
    )
    assert "7.8432197" not in str(d)


def test_a_newer_membership_pauses_an_absent_owner_and_tells_the_room_owner(w):
    room = _room(w, w["bo"], w["dee"])
    m = _create(w, room, by=w["bo"], name="Bo's watch")
    _check(w, m, 12)
    ok(w["s"].delete(f"/v1/spaces/{room}/members/{w['bo']}", params={"removed_by": w["ada"]}))
    _job("monitor-tick")
    d = _get(w, m["monitor_id"])
    assert (
        d["state"] == "paused" and "no longer has access" in d["state_reason"] and d["next_check_at"] is None
    )
    assert (
        _told(w, w["ada"], "monitor.attention")[-1]["title"] == "Monitor paused: Bo's watch"
        and _claim(w) == []
    )
    taken = _act(w, m["monitor_id"], "resume", w["dee"]).json()
    assert (taken["state"], taken["run_as"]) == ("watching", w["dee"])
