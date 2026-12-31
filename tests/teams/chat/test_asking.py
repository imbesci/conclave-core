from __future__ import annotations

import json

from tests.notifications.delivery.helpers import _ok
from tests.teams.chat.helpers import _claim


def test_a_direct_question_runs_and_only_a_link_comes_back(c):
    user = c.link(c.ben)
    _claim(c)
    c.event(user, "Which covenants are close?", thread_ref="171.1")
    [run] = [r for r in _claim(c) if r["requested_by"] == c.ben]
    assert run["prompt"] == "Which covenants are close?" and run["purpose"] == "chat"
    _ok(c.s.post(f"/v1/tasks/{run['task_id']}/deliver", json={"body": {"text": "Northwind at 3.4x"}}))
    items = [i for i in c.outbox() if i.get("to", {}).get("user_id") == user]
    [item] = items
    assert item["to"]["conversation_id"] == f"D-{user}" and item["to"]["thread_ref"] == "171.1"
    assert (
        item["link"].startswith("https://conclave.firm.example/spaces/")
        and "Northwind" not in json.dumps(item)
        and "covenants" not in json.dumps(item)
    )
    assert c.outbox() == []
    assert _ok(c.sent(item, ok=False, error="ratelimited", retry_after=0))["status"] == "queued"
    [again] = c.outbox()
    assert again["attempt"] == 2 and _ok(c.sent(item))["status"] is None
    assert _ok(c.sent(again, ref="171.2"))["status"] == "sent" and c.outbox() == []
    assert (
        c.post(f"/v1/chat/slack/outbox/{again['delivery_id']}", {"attempt": 2, "ok": True}).status_code == 422
    )


def test_a_question_that_never_starts_is_reported_back(c):
    user = c.link(c.ben)
    _claim(c)
    c.event(user, "Anything?")
    with c.tx() as conn:
        waiting = conn.execute(
            "select task_id from task where requested_by = %s and status = 'running'", (c.ben,)
        ).fetchall()
    claimed = _ok(c.s.post("/v1/launches/claim", json={"limit": 20, "queued": False}))
    [run] = [r for r in claimed if r["task_id"] in {t["task_id"] for t in waiting}]
    _ok(c.s.post(f"/v1/launches/{run['launch_id']}/failed", json={"error": "engine is down"}))
    [item] = c.outbox()
    assert "couldn’t start" in item["title"] and "engine" not in json.dumps(item)


def test_a_channel_answers_only_for_people_in_its_room(c):
    c.bind(c.desk, c.ch("C9"))
    ben, dee = c.link(c.ben), c.link(c.dee)
    _claim(c)
    assert "isn’t connected to a room you’re in" in c.event(dee, "what moved?", channel=c.ch("C9"))[0]["text"]
    assert "isn’t connected" in c.event(ben, "what moved?", channel=c.ch("C-other"))[0]["text"]
    assert "On it" in c.event(ben, "what moved?", channel=c.ch("C9"), thread_ref="55.1")[0]["text"]
    [run] = [r for r in _claim(c) if r["requested_by"] == c.ben]
    _ok(
        c.s.post(
            f"/v1/tasks/{run['task_id']}/deliver",
            json={"body": {"text": "Spreads <!channel> widened **a lot**"}},
        )
    )
    [item] = c.outbox()
    assert item["kind"] == "room" and item["to"] == {
        "conversation_id": c.ch("C9"),
        "service_url": "https://smba.trafficmanager.net/amer/",
        "thread_ref": "55.1",
        "update_ref": "",
        "scope": "channel",
    }
    text = json.dumps(item["card"])
    assert "widened **a lot**" in text and "entities" not in text and "msteams" not in text
    _ok(c.sent(item, ref="55.2"))
    with c.tx() as conn:
        assert (
            conn.execute("select status from channel_delivery where space_id = %s", (c.desk,)).fetchone()[
                "status"
            ]
            == "delivered"
        )


def test_the_channel_rules_are_checked_again_at_the_last_moment(c):
    bid = c.bind(c.desk, c.ch("C7"))
    ben = c.link(c.ben)
    _claim(c)
    for undo in ("binding", "stop", "firm"):
        c.event(ben, "what moved?", channel=c.ch("C7"))
        [run] = [r for r in _claim(c) if r["requested_by"] == c.ben]
        _ok(c.s.post(f"/v1/tasks/{run['task_id']}/deliver", json={"body": {"text": "Answer"}}))
        if undo == "binding":
            _ok(c.s.patch(f"/v1/channel-bindings/{bid}", json={"actor": c.admin(), "enabled": False}))
            assert c.outbox() == []
            _ok(c.s.patch(f"/v1/channel-bindings/{bid}", json={"actor": c.admin(), "enabled": True}))
        elif undo == "stop":
            with c.tx() as conn:
                conn.execute(
                    "insert into platform_config (actions_frozen, changed_by, reason) values (true, 'test', 'freeze')"
                )
            try:
                assert c.outbox() == [] and "paused" in c.event(ben, "hi")[0]["text"]
            finally:
                with c.tx() as conn:
                    conn.execute(
                        "insert into platform_config (actions_frozen, changed_by, reason) values (false, 'test', 'go')"
                    )
            [item] = c.outbox()
            _ok(c.sent(item))
        else:
            _ok(c.s.patch("/v1/notification-channels/teams", json={"actor": c.admin(), "enabled": False}))
            assert c.outbox() == [] and "switched off" in c.event(ben, "hi")[0]["text"]
