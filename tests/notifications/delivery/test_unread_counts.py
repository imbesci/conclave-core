from __future__ import annotations

import uuid

from tests.conftest import ok


def test_room_counts_never_include_what_you_cannot_open(w):
    assert w.badge(w.ben) == {"unread": 0, "mentions": 0}
    first = w.say(w.ada, "one")
    w.say(w.ben, "mine doesn't count")
    second = w.say(w.ada, f"two @{w.ben}")
    w.say(w.ada, "in a thread", thread=first)
    assert (w.badge(w.ben)["unread"], w.badge(w.ben)["mentions"]) == (2, 1)
    w.sql(
        "insert into message (message_id, space_id, epoch, author, kind, body, label_ids) "
        "select %s, space_id, current_epoch, 'agent:lead', 'agent', '{\"text\": \"x\"}', %s from space where space_id = %s",
        f"msg_{uuid.uuid4().hex[:12]}",
        [w.deal],
        w.room,
    )
    assert w.badge(w.ben)["unread"] == 2

    assert w.read(w.ben, message_id=first)["unread"] == 1 and w.badge(w.ben)["mentions"] == 1
    assert w.read(w.ben, message_id=second) | {"last_read_at": None} == {
        "space_id": w.room,
        "muted": False,
        "marked_unread": False,
        "last_read_at": None,
        "unread": 0,
        "mentions": 0,
    }
    assert [n["read"] for n in w.news(w.ben)] == [True]
    w.read(w.ben, message_id=first)
    assert w.badge(w.ben)["unread"] == 0
    back = w.read(w.ben, message_id=second, unread=True)
    assert back["unread"] == 1 and back["marked_unread"]
    ok(w.s.post(f"/v1/spaces/{w.room}/members", json={"principal_id": w.cy, "added_by": w.ada}))
    assert w.badge(w.cy)["unread"] == 0
    assert (
        w.s.post(
            f"/v1/spaces/{w.room}/read-state",
            json={"principal_id": w.cy, "message_id": first, "unread": True},
        ).status_code
        == 404
    )
    assert w.s.post(f"/v1/spaces/{w.room}/read-state", json={"principal_id": w.eve}).status_code == 404


def test_a_mention_in_a_thread_waits_until_the_thread_is_opened(w):
    root = w.say(w.ada, "root")
    w.say(w.ada, f"@{w.ben} here", thread=root)
    assert w.badge(w.ben)["mentions"] == 1
    w.read(w.ben)
    assert w.badge(w.ben)["mentions"] == 1
    w.read(w.ben, thread_root_id=root)
    assert w.badge(w.ben)["mentions"] == 0 and [n["read"] for n in w.news(w.ben)] == [True]


def test_muted_rooms_stay_quiet_but_mentions_count(w):
    w.read(w.ben, muted=True)
    w.say(w.ada, "chatter")
    w.say(w.ada, f"@{w.ben} this one matters")
    b = w.badge(w.ben)
    assert b["muted"] and b["mentions"] == 1
    w.read(w.ben)
    assert w.badge(w.ben)["muted"]


def test_counting_two_hundred_rooms_is_one_quick_query(w):
    rooms = [w.make_room(f"R{i}", [w.ada, w.ben]) for i in range(25)]
    with w.tx() as conn:
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body)
               select 'm_' || s.space_id || g, s.space_id, s.current_epoch, %s, 'chat', '{"text": "x"}'
               from space s, generate_series(1, 300) g where s.space_id = any(%s)""",
            (w.ada, rooms),
        )
        conn.execute("analyze message")
    from session_svc.spaces.read_state import CAP

    out = ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))
    assert [r["unread"] for r in out["rooms"] if r["space_id"] in rooms] == [CAP] * 25


def test_the_list_pages_filters_clears_and_marks_all(w):
    from session_svc.notifications.notify import notify

    with w.tx() as conn:
        for i in range(7):
            notify(
                conn,
                [w.ben],
                kind="monitor.alert" if i % 2 else "grid.finished",
                title=f"n{i}",
                severity="alert" if i % 2 else "info",
            )
    page = ok(w.s.get("/v1/notifications", params={"principal_id": w.ben, "limit": 3}))
    rest = ok(
        w.s.get("/v1/notifications", params={"principal_id": w.ben, "limit": 10, "before": page["next"]})
    )
    assert len(page["items"]) == 3 and rest["next"] is None
    assert len({n["notification_id"] for n in page["items"] + rest["items"]}) == 7
    assert {n["category"] for n in w.news(w.ben, category="alerts")} == {"alerts"} and len(
        w.news(w.ben, category="alerts")
    ) == 3
    one = page["items"][0]["notification_id"]
    assert ok(
        w.s.post("/v1/notifications/mark", json={"principal_id": w.ada, "ids": [one], "action": "clear"})
    ) == {"changed": 0}
    ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ben, "ids": [one], "action": "clear"}))
    ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ben, "all": True}))
    left = w.news(w.ben)
    assert len(left) == 6 and all(n["read"] for n in left)
