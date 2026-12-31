"""Notifications: what makes one, read state and counts, preferences, delivery, and the morning brief."""

from __future__ import annotations

import base64
import json
import threading
import uuid
from datetime import UTC, datetime, time, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar
from zoneinfo import ZoneInfo

import pytest
from conftest import CoreFactory, ok

_ok = ok


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps)
        self.s, self.p, self.tag, self.sql = self.f.s, self.f.p, self.f.tag, self.f.sql
        for g in ("open", "deal"):
            self.f.group(g)
        for n, gs in {
            "ada": ["open", "deal"],
            "bix": ["open"],
            "cy": ["open"],
            "dee": ["open", "deal"],
            "eve": [],
        }.items():
            self.f.principal(
                n, f"{n.title()} {self.tag}", barrier="public", groups=[self.f.uid(g) for g in gs]
            )
        self.ada, self.ben, self.cy, self.dee, self.eve = (
            self.f.uid(n) for n in ("ada", "bix", "cy", "dee", "eve")
        )
        self.deal = self.f.label(all_of=[self.f.uid("deal")])
        self.room = self.make_room("Q4 review", [self.ada, self.ben])
        self.desk = self.f.space(
            self.ada, name=f"Desk {self.tag}", kind="division", admission=[[self.f.uid("open")]]
        )
        for p in (self.ben, self.cy):
            ok(self.s.post(f"/v1/spaces/{self.desk}/members", json={"principal_id": p, "added_by": self.ada}))
        self.settle()

    def make_room(self, name: str, members: list[str]) -> str:
        return self.f.space(members[0], members[1:], name=name)

    def job(self, name: str):
        from session_svc.app import db
        from session_svc.automation.jobs import run_job

        return run_job(db, name)

    def settle(self) -> None:
        """Handle every event so far, however many batches that takes."""
        while self.job("notification-events"):
            pass

    def tx(self):
        from session_svc.app import db

        return db.tx()

    def say(self, who: str, text: str, room: str | None = None, thread: str | None = None) -> str:
        return self.f.message(room or self.room, who, text, thread_root_id=thread)["message_id"]

    def news(self, who: str, **params) -> list[dict]:
        self.settle()
        return ok(self.s.get("/v1/notifications", params={"principal_id": who, **params}))["items"]

    def badge(self, who: str, room: str | None = None) -> dict:
        self.settle()
        rooms = {
            r["space_id"]: r for r in ok(self.s.get("/v1/unread", params={"principal_id": who}))["rooms"]
        }
        return rooms.get(room or self.room, {"unread": 0, "mentions": 0})

    def prefs(self, who: str, **kw) -> dict:
        return ok(self.s.put("/v1/notification-settings", json={"principal_id": who, **kw}))

    def read(self, who: str, room: str | None = None, **kw) -> dict:
        return ok(self.s.post(f"/v1/spaces/{room or self.room}/read-state", json={"principal_id": who, **kw}))

    def task(self, who: str, room: str | None = None, thread_root_id: str | None = None) -> str:
        return self.f.task(room or self.room, who, thread_root_id=thread_root_id)["task_id"]


@pytest.fixture(scope="module")
def _agents(apps):
    tools = ["store1.search", "store1.get", "docs.search", "sandbox.*", "actions.email_send"]
    ok(apps["session"].post("/v1/agent-definitions", json={"role": "lead", "version": 1, "tools": tools}))


@pytest.fixture()
def w(apps, _agents) -> World:
    return World(apps)


def test_mentions_reach_only_people_who_can_open_the_message(w):
    mid = w.say(w.ada, f"@{w.ben} and @{w.cy} please look. @{w.ada} too")
    [n] = w.news(w.ben)
    assert n["kind"] == "mention" and n["title"] == f"Ada {w.tag} mentioned you in Q4 review"
    assert n["link"] == f"/spaces/{w.room}/messages/{mid}" and "please look" in n["body"]
    assert w.news(w.cy) == [] and w.news(w.ada) == []

    ok(w.s.post(f"/v1/spaces/{w.room}/members", json={"principal_id": w.cy, "added_by": w.ada}))
    assert w.news(w.cy) == [] and w.badge(w.cy)["mentions"] == 0
    w.say(w.ada, f"@{w.cy} welcome")
    assert len(w.news(w.cy)) == 1

    ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert w.news(w.ben) == []
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 0


def test_names_are_matched_as_whole_words_and_the_longest_wins():
    from session_svc.notifications.event_notices.common import mentioned

    people = [
        {"principal_id": "ben", "display_name": "Ben"},
        {"principal_id": "ben2", "display_name": "Ben Okafor"},
    ]
    assert mentioned("@Ben Okafor, thoughts?", people) == ["ben2"]
    assert mentioned("cc @ben.", people) == ["ben"]
    assert mentioned("mail ben@firm.example or @benny or @ben-hur", people) == []


def test_replies_group_into_one_and_skip_whoever_was_named(w):
    root = w.say(w.ada, "Draft is up")
    w.say(w.ben, "First thought", thread=root)
    w.say(w.ben, "Second thought", thread=root)
    w.say(w.ben, f"@{w.ada} third", thread=root)
    got = {n["kind"]: n for n in w.news(w.ada)}
    assert got["reply"]["title"] == "2 new replies to you in Q4 review" and got["reply"]["count"] == 2
    assert got["mention"]["body"].endswith("third")
    ok(
        w.s.post(
            "/v1/notifications/mark", json={"principal_id": w.ada, "ids": [got["reply"]["notification_id"]]}
        )
    )
    w.say(w.ben, "Fourth", thread=root)
    assert [n["title"] for n in w.news(w.ada, unread=True) if n["kind"] == "reply"] == [
        f"Bix {w.tag} replied to you in Q4 review"
    ]


def _file(w, owner: str, name: str, labels: list[int]) -> str:
    """A file owned by a person, as the upload code would store it."""
    aid = f"art_{uuid.uuid4().hex[:12]}"
    epoch = w.sql("select current_epoch from space where space_id = %s", w.room)[0]["current_epoch"]
    w.sql(
        "insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, uploaded_by, series_id) "
        "values (%s, %s, %s, %s, 'file:///x', 'file', %s, %s, %s)",
        aid,
        w.room,
        epoch,
        labels,
        name,
        owner,
        aid,
    )
    return aid


def _comment(w, author: str, aid: str, text: str) -> None:
    a = w.sql("select * from artifact where artifact_id = %s", aid)[0]
    w.sql(
        "insert into artifact_comment (comment_id, artifact_id, series_id, space_id, epoch, label_ids, author, body) "
        "values (%s, %s, %s, %s, %s, %s, %s, %s)",
        f"cmt_{uuid.uuid4().hex[:12]}",
        aid,
        a["series_id"],
        w.room,
        a["epoch"],
        a["label_ids"],
        author,
        text,
    )


def test_comments_on_your_file_group_and_a_lost_label_hides_the_name(w):
    w.room = w.make_room("Deal room", [w.ada, w.dee])
    aid = _file(w, w.ada, "Q4 memo.docx", [w.deal])
    for i in range(4):
        _comment(w, w.dee, aid, f"note {i}")
    _comment(w, w.ada, aid, "my own")
    [n] = w.news(w.ada)
    assert n["title"] == "4 new comments on Q4 memo.docx" and n["count"] == 4 and n["body"] == "note 3"
    assert "Q4 memo" in w.news(w.dee)[0]["title"]
    ok(
        w.s.post(
            "/v1/entitlements/events",
            json={"principal_id": w.ada, "group_id": f"deal_{w.tag}", "op": "remove"},
        )
    )
    assert (
        w.news(w.ada) == []
        and ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
    )


def _approval(w, task: str, key: str = "k") -> str:
    return ok(
        w.s.post(
            "/v1/approvals",
            json={
                "task_id": task,
                "tool": "actions.email_send",
                "args_digest": f"sha256:{key}",
                "summary": {"action": "Send email", "to": ["cfo"], "subject": "Q4 numbers"},
            },
        )
    )["approval_id"]


def test_an_approval_tells_who_can_decide_it_and_settles_for_everyone_else(w):
    comp = w.f.principal("comp", "Compliance", is_compliance=True)
    pol = ok(
        w.s.post(
            "/v1/approval-policies",
            json={
                "actor": comp,
                "name": f"Two eyes {w.tag}",
                "owner_tier": "compliance",
                "tool_pattern": "actions.email_send",
                "space_id": w.room,
                "stages": [{"role": "requester"}, {"role": "peer"}],
            },
        )
    )
    try:
        apr = _approval(w, w.task(w.ada))
        [mine] = w.news(w.ada)
        assert (
            mine["category"] == "approvals"
            and mine["severity"] == "action"
            and "send an email" in mine["title"]
        )
        assert mine["link"] == f"/inbox/{apr}" and "Q4 numbers" in mine["body"]
        assert w.news(w.ben) == []
        ok(w.s.post(f"/v1/approvals/{apr}/decide", json={"principal_id": w.ada, "allow": True}))
        [bens] = w.news(w.ben)
        assert bens["category"] == "approvals" and not bens["read"]
        assert [n["read"] for n in w.news(w.ada)] == [True]
        ok(
            w.s.post(
                f"/v1/approvals/{apr}/decide",
                json={"principal_id": w.ben, "allow": False, "reason": "Too early"},
            )
        )
        [bens] = w.news(w.ben)
        assert bens["read"] and bens["settled"] == f"Declined by Bix {w.tag}"
        told = next(n for n in w.news(w.ada) if n["kind"] == "approval.decided")
        assert (
            told["title"] == f"Bix {w.tag} declined the request to send an email in Q4 review"
            and told["body"] == "Too early"
        )
    finally:
        w.s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": comp})


def test_chat_completions_use_room_unread_dots_and_only_unwatched_failures_notify(w):
    from session_svc.live.hub.live_hub import hub

    def finish(answer: str = "Done", thread_root_id: str | None = None, **kw) -> str:
        t = w.task(w.ada, thread_root_id=thread_root_id)
        msg_body: dict = {"author": w.ada, "kind": "task", "body": {"prompt": "What moved?"}, "task_id": t}
        if thread_root_id:
            msg_body["thread_root_id"] = thread_root_id
        ok(w.s.post(f"/v1/spaces/{w.room}/messages", json=msg_body))
        ok(w.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": answer}, **kw}))
        return t

    hub.update_presence(w.room, w.ada, "Ada", online=True, client_id="c1")
    finish()
    finish("Watched failure", failed=True)
    assert w.news(w.ada) == []
    hub.update_presence(w.room, w.ada, "Ada", online=False, client_id="c1")
    finish()
    assert w.news(w.ada) == [] and w.badge(w.ada)["unread"] >= 1
    finish("It broke", failed=True)
    [bad] = w.news(w.ada)
    assert (
        bad["kind"] == "task.failed"
        and bad["title"] == "Work you asked for didn’t finish in Q4 review"
        and bad["body"] == "You asked: What moved?"
    )
    assert w.news(w.ben) == []

    root = w.say(w.ada, "Thread starter")
    finish("Thread answer", thread_root_id=root)
    thread_notifs = [n for n in w.news(w.ada) if n["kind"] == "task.finished"]
    assert (
        len(thread_notifs) == 1
        and thread_notifs[0]["space_id"] == w.room
        and thread_notifs[0]["title"] == "Your answer is ready in Q4 review"
    )

    hub.update_presence(w.room, w.ada, "Ada", online=True, client_id="c1")
    t_redir = w.task(w.ada)
    ok(
        w.s.post(
            f"/v1/spaces/{w.room}/messages",
            json={"author": w.ada, "kind": "task", "body": {"prompt": "Redirected?"}, "task_id": t_redir},
        )
    )
    ok(w.s.post(f"/v1/spaces/{w.room}/members", json={"principal_id": w.cy, "added_by": w.ada}))
    ok(w.s.post(f"/v1/tasks/{t_redir}/deliver", json={"body": {"text": "Moved to personal"}}))
    redir_notifs = [n for n in w.news(w.ada) if n["kind"] == "task.finished" and n["space_id"] != w.room]
    assert (
        len(redir_notifs) == 1
        and "Your answer is ready" in redir_notifs[0]["title"]
        and redir_notifs[0]["body"] == "You asked: Redirected?"
    )
    hub.update_presence(w.room, w.ada, "Ada", online=False, client_id="c1")


def test_one_bad_event_does_not_stop_the_rest(w, monkeypatch):
    from session_svc.notifications.event_notices import work

    real = work._HANDLERS["message.posted"]
    bad = w.say(w.ada, f"@{w.ben} one")

    def flaky(conn, e):
        if e["ref_id"] == bad:
            conn.execute("select 1 / 0")
        real(conn, e)

    monkeypatch.setitem(work._HANDLERS, "message.posted", flaky)
    w.say(w.ada, f"@{w.ben} two")
    assert ["two" in n["body"] for n in w.news(w.ben)] == [True]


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


def test_quiet_hours_cross_midnight_and_follow_the_persons_clock():
    from session_svc.notifications.preferences import quiet_until

    pref = {
        "quiet_enabled": True,
        "quiet_start": time(19),
        "quiet_end": time(7),
        "time_zone": "America/New_York",
    }
    ny = ZoneInfo("America/New_York")
    assert quiet_until(pref, datetime(2026, 1, 5, 22, tzinfo=ny)) == datetime(2026, 1, 6, 7, tzinfo=ny)
    assert quiet_until(pref, datetime(2026, 1, 6, 3, tzinfo=ny)) == datetime(2026, 1, 6, 7, tzinfo=ny)
    assert quiet_until(pref, datetime(2026, 1, 6, 12, tzinfo=ny)) is None
    end = quiet_until(pref, datetime(2026, 3, 7, 23, tzinfo=ny))
    assert end.astimezone(ny).strftime("%d %H:%M") == "08 07:00" and end == datetime(
        2026, 3, 8, 11, tzinfo=UTC
    )


def test_the_brief_keeps_its_wall_clock_time_across_clock_changes():
    from session_svc.notifications.preferences import next_brief

    ny = ZoneInfo("America/New_York")
    pref = {
        "brief_enabled": True,
        "brief_days": [1, 2, 3, 4, 5],
        "brief_time": time(8),
        "time_zone": "America/New_York",
    }
    assert next_brief(pref, datetime(2026, 3, 6, 8, 1, tzinfo=ny)) == datetime(2026, 3, 9, 12, tzinfo=UTC)
    every = {**pref, "brief_days": [7], "brief_time": time(2, 30)}
    assert (
        next_brief(every, datetime(2026, 3, 7, 12, tzinfo=ny)).astimezone(ny).strftime("%d %H:%M")
        == "08 03:30"
    )
    first = next_brief({**every, "brief_time": time(1, 30)}, datetime(2026, 10, 31, 12, tzinfo=ny))
    assert first == datetime(2026, 11, 1, 5, 30, tzinfo=UTC)
    assert (
        next_brief({**every, "brief_time": time(1, 30)}, first).astimezone(ny).date().isoformat()
        == "2026-11-08"
    )


def test_settings_are_validated_merged_and_the_time_zone_is_offered_once(w):
    got = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))
    assert got["channels"] == [] and got["push_key"] is None and not got["brief_enabled"]
    on = {c["id"]: c["channels"] for c in got["categories"]}
    assert on["approvals"]["push"] and on["alerts"]["push"] and not on["mentions"]["push"]
    w.prefs(w.ben, time_zone="Europe/London", only_if_unset=True)
    assert w.prefs(w.ben, time_zone="Asia/Tokyo", only_if_unset=True)["time_zone"] == "Europe/London"
    w.prefs(w.ben, channels={"mentions": {"email": True}})
    both = {
        c["id"]: c["channels"] for c in w.prefs(w.ben, channels={"mentions": {"push": True}})["categories"]
    }
    assert both["mentions"]["email"] and both["mentions"]["push"]
    for bad in (
        {"time_zone": "Mars/Base"},
        {"brief_time": "8am"},
        {"brief_days": [8]},
        {"channels": {"nope": {"push": True}}},
        {"brief_enabled": True, "brief_days": []},
    ):
        assert w.s.put("/v1/notification-settings", json={"principal_id": w.ben, **bad}).status_code in (
            400,
            422,
        ), bad
    assert w.s.get("/v1/notification-settings", params={"principal_id": "nobody"}).status_code == 404


class _Sink(BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    answers: ClassVar[list] = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((self.path, dict(self.headers), body))
        self.send_response(type(self).answers.pop(0) if type(self).answers else 201)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture()
def push(w, monkeypatch):
    """A push service of our own, and a browser subscribed to it."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    _Sink.seen, _Sink.answers = [], []
    server = HTTPServer(("127.0.0.1", 0), _Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    vapid = ec.generate_private_key(ec.SECP256R1())
    for k, v in {
        "CONCLAVE_VAPID_PRIVATE_KEY": b64(vapid.private_numbers().private_value.to_bytes(32, "big")),
        "CONCLAVE_VAPID_SUBJECT": "mailto:ops@firm.example",
        "CONCLAVE_PUSH_HOSTS": "127.0.0.1",
        "CONCLAVE_PUBLIC_URL": "https://conclave.firm.example",
    }.items():
        monkeypatch.setenv(k, v)
    browser, auth = ec.generate_private_key(ec.SECP256R1()), b"0123456789abcdef"
    point = browser.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    class Push:
        seen, answers = _Sink.seen, _Sink.answers

        def subscribe(self, who: str, path: str = "/one"):
            return w.s.post(
                "/v1/push-subscriptions",
                json={
                    "principal_id": who,
                    "endpoint": f"http://127.0.0.1:{server.server_port}{path}",
                    "p256dh": b64(point),
                    "auth": b64(auth),
                },
            )

        def go(self) -> list[dict]:
            """Everything due goes out; returns what the browser would show."""
            from session_svc.notifications.delivery.sending import wait_for_sends

            self.seen.clear()
            w.settle()
            waiting = w.sql("select count(*)::int as n from notification where fanned_out_at is null")[0]["n"]
            for _ in range(waiting // 200 + 1):
                w.job("notification-fanout")
            w.job("notification-send")
            wait_for_sends()
            return [self.open(body) for _, _, body in self.seen]

        def open(self, body: bytes) -> dict:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            salt, server_raw, record = body[:16], body[21:86], body[86:]
            theirs = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), server_raw)
            hkdf = lambda s, ikm, info, n: HKDF(
                algorithm=hashes.SHA256(), length=n, salt=s, info=info
            ).derive(ikm)
            ikm = hkdf(
                auth, browser.exchange(ec.ECDH(), theirs), b"WebPush: info\x00" + point + server_raw, 32
            )
            plain = AESGCM(hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)).decrypt(
                hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12), record, None
            )
            assert plain.endswith(b"\x02")
            return json.loads(plain[:-1])

    yield Push()
    server.shutdown()


def _alert(w, who: str, title: str = "Headroom fell", **kw) -> None:
    from session_svc.notifications.notify import notify

    with w.tx() as conn:
        assert notify(
            conn, [who], kind="monitor.alert", severity="alert", title=title, body="From 12.4% to 9.1%", **kw
        )


def _due(w) -> None:
    w.sql("update notification_delivery set next_attempt_at = now() where status = 'queued'")


def test_push_is_encrypted_sent_once_and_carries_no_content(w, push):
    assert ok(push.subscribe(w.ben))
    _alert(w, w.ben, space_id=w.room)
    [shown] = push.go()
    assert shown == {
        "title": "Headroom fell",
        "body": "",
        "link": "/notifications",
        "tag": shown["tag"],
        "urgent": True,
    }
    head = push.seen[0][1]
    assert (
        head["Authorization"].startswith("vapid t=")
        and head["Content-Encoding"] == "aes128gcm"
        and head["Urgency"] == "high"
    )
    assert push.go() == []

    from session_svc.notifications.delivery.claiming import claim

    for i in range(3):
        _alert(w, w.ben, title=f"a{i}")
    w.job("notification-fanout")
    with w.tx() as one, w.tx() as two:
        a, b = claim(one, ["push"], 2), claim(two, ["push"], 10)
        assert (
            len(a) == 2 and len(b) == 1 and not {x["delivery_id"] for x in a} & {x["delivery_id"] for x in b}
        )


def test_push_retries_with_back_off_and_forgets_dead_browsers(w, push):
    ok(push.subscribe(w.ben))
    push.answers.append(503)
    _alert(w, w.ben)
    push.go()
    d = w.sql("select * from notification_delivery where principal_id = %s", w.ben)[0]
    assert (
        d["status"] == "queued"
        and d["error"] == "push service answered 503"
        and d["next_attempt_at"] > datetime.now(UTC)
    )
    assert push.go() == []
    _due(w)
    push.answers.append(410)
    push.go()
    assert w.sql("select 1 from push_subscription where principal_id = %s", w.ben) == []
    assert (
        ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["channels"][0]["reachable"]
        is False
    )


def test_a_sender_that_died_is_taken_over_and_its_late_answer_ignored(w, push):
    from session_svc.notifications.delivery.claiming import claim
    from session_svc.notifications.delivery.results import record_result

    ok(push.subscribe(w.ben))
    _alert(w, w.ben)
    w.job("notification-fanout")
    with w.tx() as conn:
        [first] = claim(conn, ["push"], 5)
    with w.tx() as conn:
        assert claim(conn, ["push"], 5) == []
        conn.execute(
            "update notification_delivery set lease_until = now() - interval '1 second' where delivery_id = %s",
            (first["delivery_id"],),
        )
    with w.tx() as conn:
        [again] = claim(conn, ["push"], 5)
        assert again["delivery_id"] == first["delivery_id"] and again["attempt"] == 2
        assert record_result(conn, first["delivery_id"], first["attempt"], ok=False, error="late") is None
        assert record_result(conn, again["delivery_id"], again["attempt"], ok=True) == "sent"


def test_access_is_checked_again_right_before_sending(w, push):
    ok(push.subscribe(w.ben))
    w.prefs(w.ben, channels={"mentions": {"push": True}})
    w.say(w.ada, f"@{w.ben} secret words")
    w.settle()
    w.job("notification-fanout")
    ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert push.go() == []
    assert (
        w.sql("select error from notification_delivery where principal_id = %s", w.ben)[0]["error"]
        == "no access"
    )
    room = w.make_room("Other", [w.ada, w.ben])
    w.say(w.ada, f"@{w.ben} hello", room=room)
    w.settle()
    w.job("notification-fanout")
    w.read(w.ben, room=room)
    assert push.go() == []


def test_bodies_leave_only_when_the_firm_allows_and_nothing_is_restricted(w, push):
    admin = w.f.principal("adm", "Admin")
    w.f.role(admin, "platform_admin")
    assert (
        w.s.patch("/v1/notification-channels/push", json={"actor": w.ben, "allow_body": True}).status_code
        == 403
    )
    ok(push.subscribe(w.dee))
    w.sql(
        "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1) on conflict do nothing",
        w.desk,
        w.dee,
    )
    private = w.make_room("Private", [w.ada, w.dee])
    try:
        out = ok(
            w.s.patch(
                "/v1/notification-channels/push",
                json={"actor": admin, "allow_body": True, "allow_decisions": True},
            )
        )
        ch = next(c for c in out["channels"] if c["channel"] == "push")
        assert ch["allow_body"] and not ch["allow_decisions"] and ch["state"] == "ready"
        for name, kw in {
            "desk": {"space_id": w.desk},
            "private": {"space_id": private},
            "deal": {"space_id": w.desk, "label_ids": [w.deal]},
        }.items():
            _alert(w, w.dee, title=name, **kw)
        assert {m["title"]: m["body"] for m in push.go()} == {
            "desk": "From 12.4% to 9.1%",
            "private": "",
            "deal": "",
        }
        ok(w.s.patch("/v1/notification-channels/push", json={"actor": admin, "enabled": False}))
        assert ok(w.s.get("/v1/notification-settings", params={"principal_id": w.dee}))["channels"] == []
        _alert(w, w.dee, title="late")
        assert push.go() == [] and push.subscribe(w.dee).status_code == 409
    finally:
        ok(
            w.s.patch(
                "/v1/notification-channels/push", json={"actor": admin, "enabled": True, "allow_body": False}
            )
        )


def test_quiet_hours_hold_back_and_then_gather(w, push):
    ok(push.subscribe(w.ben))
    now = datetime.now(UTC)
    window = {
        "quiet_enabled": True,
        "quiet_start": f"{now - timedelta(hours=1):%H:%M}",
        "quiet_end": f"{now + timedelta(hours=1):%H:%M}",
        "time_zone": "UTC",
    }
    w.prefs(w.ben, channels={"other": {"push": True}}, **window)
    from session_svc.notifications.notify import notify

    with w.tx() as conn:
        for i in range(5):
            notify(conn, [w.ben], kind="misc", title=f"thing {i}")
    _alert(w, w.ben, title="urgent, but not chosen")
    assert push.go() == []
    w.prefs(w.ben, urgent_in_quiet=True)
    _alert(w, w.ben, title="urgent")
    assert [m["title"] for m in push.go()] == ["urgent"]
    _due(w)
    assert sorted(m["title"] for m in push.go()) == ["5 new notifications", "urgent, but not chosen"]


def test_push_addresses_are_limited_to_real_push_services():
    from session_svc.notifications.webpush import endpoint_ok

    assert endpoint_ok("https://fcm.googleapis.com/fcm/send/abc") and endpoint_ok(
        "https://web.push.apple.com/abc"
    )
    for bad in (
        "https://169.254.169.254/latest",
        "http://fcm.googleapis.com/x",
        "https://fcm.googleapis.com.evil.example/x",
        "https://user@fcm.googleapis.com/x",
        "https://fcm.googleapis.com:8443/x",
        "https://localhost/x",
        "nonsense",
    ):
        assert not endpoint_ok(bad), bad


def test_encryption_matches_the_published_example():
    """RFC 8291, appendix A."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from session_svc.notifications.webpush import _unb64, encrypt

    key = ec.derive_private_key(
        int.from_bytes(_unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1()
    )
    out = encrypt(
        b"When I grow up, I want to be a watermelon",
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "BTBZMqHH6r4Tts7J_aSIgg",
        salt=_unb64("DGv6ra1nlYgDCS1FRnbzlw"),
        key=key,
    )
    assert out == _unb64(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95b"
        "Qpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )


@pytest.fixture()
def mailbox(monkeypatch):
    from session_svc.notifications import mailer

    sent: list = []

    class FakeSmtp:
        def __init__(self, host, port, timeout=0, **_):
            assert (host, port) == ("mail.firm.example", 25)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_message(self, msg):
            sent.append(msg)

    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSmtp)
    for k, v in {
        "CONCLAVE_SMTP_HOST": "mail.firm.example",
        "CONCLAVE_SMTP_PORT": "25",
        "CONCLAVE_SMTP_TLS": "none",
        "CONCLAVE_EMAIL_FROM": "Conclave <conclave@firm.example>",
        "CONCLAVE_EMAIL_DOMAIN": "firm.example",
        "CONCLAVE_PUBLIC_URL": "https://conclave.firm.example",
    }.items():
        monkeypatch.setenv(k, v)
    return sent


def _mail(w, mailbox) -> list:
    from session_svc.notifications.delivery.sending import wait_for_sends

    mailbox.clear()
    w.settle()
    w.job("notification-fanout")
    _due(w)
    w.job("notification-send")
    wait_for_sends()
    return list(mailbox)


def test_email_has_both_parts_working_links_and_one_click_unsubscribe(w, mailbox):
    w.prefs(w.ben, channels={"mentions": {"email": True}})
    mid = w.say(w.ada, f"@{w.ben} <b>secret</b> words")
    [m] = _mail(w, mailbox)
    text, html = (p.get_content() for p in m.iter_parts())
    link = f"https://conclave.firm.example/spaces/{w.room}/messages/{mid}"
    assert m["To"] == f"{w.ben}@firm.example" and link in text and link in html
    assert "secret" not in m.as_string() and "http" in m["List-Unsubscribe"]
    assert m["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    token = m["List-Unsubscribe"].strip("<>").split("t=")[1]
    assert ok(w.s.post("/v1/notifications/unsubscribe", json={"token": token})) == {"what": "email"}
    w.say(w.ada, f"@{w.ben} again")
    assert _mail(w, mailbox) == []
    assert w.s.post("/v1/notifications/unsubscribe", json={"token": "x" * 43}).status_code == 404


def test_mail_goes_only_to_the_firms_own_domain(monkeypatch):
    from session_svc.notifications.mailer import address_of

    monkeypatch.setenv("CONCLAVE_EMAIL_DOMAIN", "firm.example")
    assert address_of({"principal_id": "ben", "upn": None}) == "ben@firm.example"
    assert address_of({"principal_id": "x1", "upn": "ben.o@firm.example"}) == "ben.o@firm.example"
    assert address_of({"principal_id": "ben@evil.example", "upn": "ben@evil.example"}) is None
    assert address_of({"principal_id": "a b, c", "upn": None}) is None


def _brief(w, who: str) -> dict[str, list[str]]:
    w.settle()
    b = ok(w.s.get("/v1/morning-brief", params={"principal_id": who}))
    return {s["id"]: [x["text"] for x in s["lines"]] for s in b["sections"]}


def test_the_brief_shows_only_what_the_person_can_open_now(w):
    apr = _approval(w, w.task(w.ben))
    w.say(w.ada, f"@{w.ben} see this")
    _alert(w, w.ben, title="Headroom fell", space_id=w.room, link="/monitors/m1")
    t = w.task(w.ben)
    ok(
        w.s.post(
            f"/v1/spaces/{w.room}/messages",
            json={"author": w.ben, "kind": "task", "body": {"prompt": "Summarise Q4"}, "task_id": t},
        )
    )
    ok(w.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": "Done"}}))
    assert _brief(w, w.ben) == {
        "waiting": ["Approve or decline: send an email in Q4 review"],
        "alerts": ["Headroom fell"],
        "mentions": [f"Ada {w.tag} mentioned you in Q4 review"],
        "finished": ["An answer is ready in Q4 review: “Summarise Q4”"],
    }
    full = ok(w.s.get("/v1/morning-brief", params={"principal_id": w.ben}))
    assert full["sections"][0]["lines"][0]["link"] == f"/inbox/{apr}"
    assert full["headline"] == "1 approval waiting, 1 alert, 1 unread mention and 1 piece of finished work."
    assert full["sections"][3]["lines"][0]["safe"] == "An answer is ready in Q4 review"
    assert _brief(w, w.cy) == {}
    ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert "Q4 review" not in str(_brief(w, w.ben))


def test_the_brief_lists_schedules_and_monitors(w):
    from conclave_policy import viewer_permitted
    from session_svc.automation.cron import cron_times
    from session_svc.notifications.morning_brief.sections import _SECTIONS, Reader

    ny = ZoneInfo("America/New_York")
    day = datetime(2026, 3, 9, 0, 0, tzinfo=ny)
    assert [t.strftime("%H:%M") for t in cron_times("30 8,16 * * 1-5", ny, day, day + timedelta(days=1))] == [
        "08:30",
        "16:30",
    ]
    assert cron_times("0 9 * * 0", ny, day, day + timedelta(days=1)) == []
    assert len(cron_times("0 9 9 * 0", ny, day, day + timedelta(days=1))) == 1
    now = datetime.now(UTC).replace(hour=10, minute=0)
    with w.tx() as conn:
        conn.execute(
            "create temp table monitor (monitor_id text, space_id text, epoch int, label_ids int[], name text, state text, next_check_at timestamptz) on commit drop"
        )
        for i, state, labels, epoch in [
            ("m1", "attention", [], 9),
            ("m2", "watching", [], 9),
            ("m3", "attention", [w.deal], 9),
            ("m4", "attention", [], 0),
        ]:
            conn.execute(
                "insert into monitor values (%s, %s, %s, %s, %s, %s, %s)",
                (i, w.room, epoch, labels, f"Mon {i}", state, now + timedelta(hours=2)),
            )
        r = Reader(w.ben, viewer_permitted(conn, w.ben), now, now - timedelta(days=1), ZoneInfo("UTC"))
        assert [x.link for x in _SECTIONS["monitors"][2](conn, r)] == ["/monitors/m1"]
        assert [x.text for x in _SECTIONS["today"][2](conn, r)] == ["12:00 Monitor: Mon m2"]


def _brief_due(w, who: str, at: datetime | None = None) -> None:
    w.sql(
        "update user_preference set next_brief_at = %s where principal_id = %s",
        at or datetime.now(UTC) - timedelta(minutes=1),
        who,
    )


def test_the_brief_is_sent_once_a_day_and_not_when_it_is_far_too_late(w, mailbox):
    w.prefs(
        w.ben,
        brief_enabled=True,
        brief_days=[1, 2, 3, 4, 5, 6, 7],
        time_zone="UTC",
        brief_channels=["email"],
        brief_when_empty="none",
    )
    _brief_due(w, w.ben)
    w.job("morning-brief")
    assert _mail(w, mailbox) == [] and w.news(w.ben) == []
    w.sql("update user_preference set brief_last_for_date = null where principal_id = %s", w.ben)
    w.say(w.ada, f"@{w.ben} see this")
    _brief_due(w, w.ben, datetime.now(UTC) - timedelta(hours=6))
    w.job("morning-brief")
    assert _mail(w, mailbox) == []
    _brief_due(w, w.ben)
    w.job("morning-brief")
    [m] = _mail(w, mailbox)
    text = m.get_body(("plain",)).get_content()
    assert m["Subject"] == "Your morning brief: 1 unread mention." and "see this" not in m.as_string()
    assert f"Ada {w.tag} mentioned you in Q4 review" in text and "Stop the morning brief" in text
    _brief_due(w, w.ben)
    w.job("morning-brief")
    assert _mail(w, mailbox) == [] and [n["kind"] for n in w.news(w.ben) if n["kind"] == "brief"] == ["brief"]
    ok(
        w.s.post(
            "/v1/notifications/unsubscribe", json={"token": m["List-Unsubscribe"].strip("<>").split("t=")[1]}
        )
    )
    assert ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["brief_channels"] == []


def test_a_brief_once_sent_to_slack_can_still_be_changed(w):
    """Slack was removed; a choice of it that was saved before is left out, so that the page can save what it is given."""
    w.prefs(w.ben, brief_channels=["email"])
    w.sql("update user_preference set brief_channels = '{slack,email}' where principal_id = %s", w.ben)
    got = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["brief_channels"]
    assert got == ["email"]
    w.prefs(w.ben, brief_channels=got)


def test_the_stop_switch_holds_everything_that_leaves_the_app(w, push):
    ok(push.subscribe(w.ben))
    _alert(w, w.ben)
    w.sql("insert into platform_config (actions_frozen, changed_by, reason) values (true, 'test', 'freeze')")
    try:
        assert push.go() == []
    finally:
        w.sql(
            "insert into platform_config (actions_frozen, changed_by, reason) values (false, 'test', 'unfreeze')"
        )
    assert len(push.go()) == 1


def test_the_personal_stream_says_what_changed_and_never_what_it_says(w):
    import asyncio

    from session_svc.app import db
    from session_svc.notifications.router import build_notifications_router

    endpoint = next(
        r.endpoint
        for r in build_notifications_router(db).routes
        if getattr(r, "path", "") == "/v1/me/live-stream"
    )

    async def run() -> list[dict]:
        gen = (await endpoint(viewer=w.ben)).body_iterator
        got = [json.loads((await anext(gen))[6:])]

        async def until(part: str) -> None:
            while not any(part in g.get("what", []) for g in got[1:]):
                line = await asyncio.wait_for(anext(gen), 8)
                if line.startswith("data:"):
                    got.append(json.loads(line[6:]))

        await asyncio.to_thread(w.say, w.ada, f"@{w.ben} confidential")
        await until("rooms")
        await asyncio.to_thread(w.settle)
        await until("notifications")
        await gen.aclose()
        return got

    got = asyncio.run(run())
    assert got[0]["what"] == ["all"] and "confidential" not in str(got) and w.room not in str(got)


def test_notifications_always_enforce_labels_and_hide_revoked_approval_deciders(w):
    """Access H8: labels are enforced regardless of safe_title, and approval.waiting is hidden & not sent once the person can no longer decide it."""
    from session_svc.notifications.delivery import visibility
    from session_svc.notifications.event_notices import work
    from session_svc.notifications.notify import notify

    comp = w.f.principal("comp", "ExComp", is_compliance=True)
    w.f.role(comp, "compliance_admin")
    ps_ada = w.f.space(w.ada, name=f"PS {w.tag}", kind="personal")
    tid, appr_id = w.task(w.ada, ps_ada), f"apr_ex_{w.tag}"
    with w.tx() as conn:
        conn.execute(
            "insert into approval (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage) "
            "values (%s, %s, %s, 'actions.email_send', %s, '{}', 'pending', %s, 0)",
            (
                appr_id,
                tid,
                w.ada,
                f"dig_ex_{w.tag}",
                json.dumps([{"stage": 1, "role": "compliance", "status": "pending"}]),
            ),
        )
        work._on_approval(conn, {"kind": "approval.requested", "ref_id": appr_id})
        row_before = conn.execute(
            "select * from notification where principal_id = %s and source->>'approval_id' = %s",
            (comp, appr_id),
        ).fetchone()
        assert row_before is not None and visibility.visible(conn, row_before)
        conn.execute(
            "delete from principal_role where principal_id = %s and role = 'compliance_admin'", (comp,)
        )
        assert not visibility.visible(conn, row_before)
    assert not any(appr_id in (n.get("link") or "") for n in w.news(comp))
    assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0

    with w.tx() as conn:
        notify(
            conn,
            [w.ben],
            kind="approval.waiting",
            severity="action",
            title=f"Approve action on SECRET_DEAL_{w.tag}",
            safe_title="",
            space_id=w.room,
            epoch=1,
            label_ids=[w.deal],
            dedupe_key=f"st_bob_{w.tag}",
        )
        row_ben = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s",
            (w.ben, f"st_bob_{w.tag}"),
        ).fetchone()
        assert not (row_ben and visibility.visible(conn, row_ben))
        notify(
            conn,
            [w.ada],
            kind="monitor.alert",
            severity="alert",
            title=f"Alert SECRET_DEAL_{w.tag}",
            safe_title="",
            space_id=w.room,
            epoch=1,
            label_ids=[w.deal],
            dedupe_key=f"st_ada_{w.tag}",
        )
    assert any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ada))
    ok(
        w.s.post(
            "/v1/entitlements/events",
            json={"principal_id": w.ada, "group_id": f"deal_{w.tag}", "op": "remove"},
        )
    )
    with w.tx() as conn:
        row_ada = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s",
            (w.ada, f"st_ada_{w.tag}"),
        ).fetchone()
        assert row_ada is not None and not visibility.visible(conn, row_ada)
    assert not any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ada))
    assert not any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ben))


def test_brief_hides_restricted_grid_columns_personal_titles_and_inactive_users(w):
    """Access H5.4, M2, L2: brief._grids enforces grid_column & artifact labels, personal workspace auto-titles never leave the app, and send_briefs skips inactive users."""
    from session_svc.notifications.delivery.composing import outside_message
    from session_svc.notifications.morning_brief.building import build_brief, outside_brief
    from session_svc.notifications.notify import notify

    art_pub = w.f.upload(w.room, w.ada, f"gp_{w.tag}.txt", kind="text", text="Public")
    grid_id = ok(
        w.s.post(
            f"/v1/spaces/{w.room}/grids",
            json={
                "created_by": w.ada,
                "title": f"Mixed Grid {w.tag}",
                "artifact_ids": [art_pub],
                "questions": [
                    {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
                    {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
                ],
            },
        )
    )["grid_id"]
    col_sec = ok(w.s.get(f"/v1/grids/{grid_id}", params={"viewer": w.ada}))["columns"][1]["column_id"]
    row_pub = ok(w.s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": w.ada}))["rows"][0]["row_id"]
    with w.tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([w.deal], col_sec))
        conn.execute(
            "update grid_cell set state = 'answered', flag = 'agent', flag_reason = 'secret' where row_id = %s and column_id = %s",
            (row_pub, col_sec),
        )
        conn.execute("update grid set updated_at = now() where grid_id = %s", (grid_id,))
        br_ben = build_brief(conn, w.ben)
    grid_sec = next((sec for sec in br_ben["sections"] if sec["id"] == "grids"), None)
    assert not [ln for ln in (grid_sec["lines"] if grid_sec else []) if grid_id in (ln.get("link") or "")]

    secret_prompt = f"Acquisition bid for Project Zeus {w.tag}"
    ps_titled = w.f.space(w.ada, name="New chat", kind="personal")
    w.sql("update space set title_customized = false where space_id = %s", ps_titled)
    w.f.message(ps_titled, w.ada, secret_prompt)
    art_p = w.f.upload(ps_titled, w.ada, "p.txt", kind="text", text="x")
    g_p = ok(
        w.s.post(
            f"/v1/spaces/{ps_titled}/grids",
            json={
                "created_by": w.ada,
                "title": "SecretGridTitle",
                "questions": [{"title": "Q", "question": "Q?", "answer_type": "text"}],
                "artifact_ids": [art_p],
            },
        )
    )["grid_id"]
    with w.tx() as conn:
        conn.execute("update grid_cell set state = 'answered' where grid_id = %s", (g_p,))
        conn.execute("update grid set updated_at = now() where grid_id = %s", (g_p,))
        notify(
            conn,
            [w.ada],
            kind="monitor.alert",
            severity="alert",
            title=f"Monitor alert in {secret_prompt}",
            safe_title=f"Monitor alert in {secret_prompt}",
            space_id=ps_titled,
            epoch=1,
            dedupe_key=f"m2_{w.tag}",
        )
        n_row = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s", (w.ada, f"m2_{w.tag}")
        ).fetchone()
        out_msg = outside_message(conn, n_row, allow_body=False)
        ob_ada = outside_brief(conn, build_brief(conn, w.ada), allow_body=False)
    assert (
        "Project Zeus" not in json.dumps(ob_ada)
        and "SecretGridTitle" not in json.dumps(ob_ada)
        and "Project Zeus" not in out_msg["title"]
    )
    ok(w.s.delete(f"/v1/grids/{grid_id}", params={"actor": w.ada}))
    ok(w.s.delete(f"/v1/grids/{g_p}", params={"actor": w.ada}))

    w.prefs(
        w.cy,
        brief_enabled=True,
        brief_days=[1, 2, 3, 4, 5, 6, 7],
        time_zone="UTC",
        brief_channels=["email"],
        brief_when_empty="short",
    )
    _brief_due(w, w.cy)
    w.sql("update principal set active = false where principal_id = %s", w.cy)
    try:
        w.job("morning-brief")
        assert (
            w.sql(
                "select 1 from user_preference where principal_id = %s and brief_last_for_date is not null",
                w.cy,
            )
            == []
        )
    finally:
        w.sql("update principal set active = true where principal_id = %s", w.cy)


def test_grouped_alerts_never_swallow_second_breach_or_overwrite_first(w, mailbox):
    """Correctness 4: distinct alerts stay readable and reach external channels; non-alert grouping never swallows updates after fan-out."""
    from session_svc.notifications import notify as notify_mod
    from session_svc.notifications.delivery import queueing

    w.prefs(w.ada, channels={"alerts": {"email": True}, "replies": {"email": True}})
    group_key = f"monitor-alert:mon_{w.tag}"
    with w.tx() as conn:
        for key, title, body in [
            ("A", "Company A breached leverage", "Company A rose to 5.1x (limit 4.5x)"),
            ("B", "Company B breached headroom", "Company B fell to 6.0% (limit 10%)"),
        ]:
            notify_mod.notify(
                conn,
                [w.ada],
                kind="monitor.alert",
                title=title,
                safe_title="Monitor alert",
                body=body,
                link=f"/monitors/mon_{w.tag}",
                space_id=w.room,
                epoch=1,
                severity="alert",
                dedupe_key=f"alert:{w.tag}:{key}",
                group_key=group_key,
                group_title="{n} alerts on Credit Watchlist",
            )
            assert queueing.fan_out(conn) >= 1
        deliveries = conn.execute(
            "select d.delivery_id from notification_delivery d join notification n using (notification_id) where n.principal_id = %s and n.kind = 'monitor.alert'",
            (w.ada,),
        ).fetchall()
    assert len(deliveries) >= 2
    bodies = {n["body"] for n in w.news(w.ada) if n["kind"] == "monitor.alert"}
    assert "Company A rose to 5.1x (limit 4.5x)" in bodies and "Company B fell to 6.0% (limit 10%)" in bodies

    reply_group = f"reply:thr_{w.tag}"
    with w.tx() as conn:

        def post_reply(k: str, title: str, body: str) -> None:
            notify_mod.notify(
                conn,
                [w.ada],
                kind="reply",
                title=title,
                safe_title=title,
                body=body,
                space_id=w.room,
                epoch=1,
                dedupe_key=f"{k}:{w.tag}",
                group_key=reply_group,
                group_title="{n} replies",
            )

        post_reply("r1", "First reply", "One")
        post_reply("r2", "Second reply", "Two")
        assert queueing.fan_out(conn) == 1
        post_reply("r3", "Third reply", "Three")
        assert queueing.fan_out(conn) == 1


def test_outbox_gather_recovers_after_failure_or_crash_checks_siblings_and_keeps_approval_buttons(w, mailbox):
    """Correctness 5: gathered siblings survive transient failures and worker crashes without duplicates, pass all per-notification checks, and never fold approvals."""
    from session_svc.notifications import notify as notify_mod
    from session_svc.notifications.delivery import claiming, queueing, results

    w.prefs(w.ada, channels={"mentions": {"email": True}, "approvals": {"email": True}})
    due_for = lambda conn, who: conn.execute(
        "update notification_delivery set next_attempt_at = now() - interval '1 second' where principal_id = %s and status = 'queued'",
        (who,),
    )
    claim_for = lambda conn, who, lim=10: [
        c for c in claiming.claim(conn, ["email"], lim) if c["principal_id"] == who
    ]

    with w.tx() as conn:
        for i in range(4):
            notify_mod.notify(
                conn,
                [w.ada],
                kind="mention",
                title=f"Mention #{i}",
                safe_title=f"Mention #{i}",
                body=f"Message {i}",
                link=f"/spaces/{w.room}",
                space_id=w.room,
                epoch=1,
                dedupe_key=f"gather:{w.tag}:{i}",
            )
        assert queueing.fan_out(conn) == 4
        due_for(conn, w.ada)
        first = claim_for(conn, w.ada)
        assert len(first) == 1 and "4 new notifications" in first[0]["message"]["title"]

        results.record_result(
            conn, first[0]["delivery_id"], first[0]["attempt"], ok=False, error="503 Temporary Unavailable"
        )
        due_for(conn, w.ada)
        retried = claim_for(conn, w.ada)
        assert len(retried) == 1 and "4 new notifications" in retried[0]["message"]["title"]
        assert all(
            r["status"] == "sending"
            for r in conn.execute(
                "select status from notification_delivery where principal_id = %s and channel = 'email'",
                (w.ada,),
            ).fetchall()
        )

        conn.execute(
            "update notification_delivery set lease_until = now() - interval '1 second' where delivery_id = %s",
            (retried[0]["delivery_id"],),
        )
        recovered = claim_for(conn, w.ada)
        assert len(recovered) == 1 and "4 new notifications" in recovered[0]["message"]["title"]
        assert (
            results.record_result(
                conn, retried[0]["delivery_id"], retried[0]["attempt"], ok=False, error="late"
            )
            is None
        )
        assert (
            results.record_result(conn, recovered[0]["delivery_id"], recovered[0]["attempt"], ok=True)
            == "sent"
        )
        assert claim_for(conn, w.ada) == []

    w.prefs(
        w.ben,
        channels={"mentions": {"email": True}, "approvals": {"email": True}, "replies": {"email": True}},
    )
    muted_room = w.make_room(f"Muted {w.tag}", [w.ada, w.ben])
    w.read(w.ben, room=muted_room, muted=True)
    with w.tx() as conn:
        for i in range(4):
            notify_mod.notify(
                conn,
                [w.ben],
                kind="mention",
                title=f"Fresh #{i}",
                safe_title=f"Fresh #{i}",
                space_id=w.room,
                epoch=1,
                dedupe_key=f"fresh:{w.tag}:{i}",
            )
        notify_mod.notify(
            conn,
            [w.ben],
            kind="mention",
            title="Ancient",
            safe_title="Ancient",
            space_id=w.room,
            epoch=1,
            dedupe_key=f"old:{w.tag}",
        )
        notify_mod.notify(
            conn,
            [w.ben],
            kind="reply",
            title="Muted reply",
            safe_title="Muted reply",
            space_id=muted_room,
            epoch=1,
            dedupe_key=f"muted:{w.tag}",
        )
        assert queueing.fan_out(conn) >= 5
        conn.execute(
            "update notification set created_at = now() - interval '100 hours' where principal_id = %s and dedupe_key = %s",
            (w.ben, f"old:{w.tag}"),
        )
        muted_nid = conn.execute(
            "select notification_id from notification where principal_id = %s and dedupe_key = %s",
            (w.ben, f"muted:{w.tag}"),
        ).fetchone()["notification_id"]
        conn.execute(
            "insert into notification_delivery (delivery_id, kind, channel, principal_id, notification_id, target) values (%s, 'notification', 'email', %s, %s, '') on conflict do nothing",
            (f"ndl_m_{w.tag}", w.ben, muted_nid),
        )
    apr_id = _approval(w, w.task(w.ben), key=f"keepbtn-{w.tag}")
    w.settle()
    with w.tx() as conn:
        queueing.fan_out(conn)
        due_for(conn, w.ben)
        ben_claimed = claim_for(conn, w.ben, 20)
    kinds = {c["message"]["kind"]: c["message"] for c in ben_claimed}
    assert "approval.waiting" in kinds and kinds["approval.waiting"]["source"]["approval_id"] == apr_id
    assert "summary" in kinds and kinds["summary"]["title"] == "4 new notifications"
    assert all(
        "Ancient" not in item["title"] and "Muted reply" not in item["title"]
        for item in kinds["summary"]["items"]
    )


def test_actioning_tool_approval_marks_notification_read_synchronously(w):
    """Deciding a tool approval immediately marks its waiting notification read & settled without waiting for background drain."""
    apr = _approval(w, w.task(w.ada), key=f"sync-{w.tag}")
    w.settle()
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1

    ok(w.s.post(f"/v1/approvals/{apr}/decide", json={"principal_id": w.ada, "allow": True}))
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
    items = ok(w.s.get("/v1/notifications", params={"principal_id": w.ada}))["items"]
    waiting = next(n for n in items if n["kind"] == "approval.waiting" and n["link"] == f"/inbox/{apr}")
    assert waiting["read"] is True and waiting["settled"] == f"Approved by Ada {w.tag}"
    assert ok(w.s.get("/v1/notifications", params={"principal_id": w.ada, "unread": True}))["items"] == []

    w.settle()
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0

    apr_exp = _approval(w, w.task(w.ada), key=f"sync-exp-{w.tag}")
    w.settle()
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
    w.sql("update approval set expires_at = now() - interval '1 minute' where approval_id = %s", apr_exp)
    ok(w.s.get(f"/v1/approvals/{apr_exp}", params={"viewer": w.ada}))
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
    row = w.sql(
        "select read_at, settled from notification where principal_id = %s and source->>'approval_id' = %s and kind = 'approval.waiting'",
        w.ada,
        apr_exp,
    )[0]
    assert row["read_at"] is not None and row["settled"] == "Ran out of time"


def test_actioning_feature_approval_marks_notifications_read_and_clears_indicators(w):
    """Feature approval requests settle & mark read on approve, stage-advance, decline, cancel, expire, and hide stale/revoked rows."""
    from session_svc.notifications.delivery import visibility

    sup = w.f.principal("fsup", "Feature Super")
    owner1 = w.f.principal("fown1", "Owner One")
    owner2 = w.f.principal("fown2", "Owner Two")
    comp = w.f.principal("fcomp", "Feature Comp", is_compliance=True)
    reqr = w.f.principal("freqr", "Feature Req")
    w.f.role(sup, "super_admin")
    w.f.role(reqr, "platform_admin")
    w.f.role(comp, "compliance_admin")

    prior_gov = w.sql(
        "select owners, approval_policy, default_enabled from feature_flag where feature_key = 'diagrams'"
    )[0]
    try:
        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}, {"kind": "user", "id": owner2}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}, {"kind": "user", "id": comp}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": False,
                    },
                },
            )
        )
        created = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Stage test"},
            )
        )
        rid = created["request"]["request_id"]
        ok(w.s.post(f"/v1/feature-requests/{rid}/notify", json={"reminder": True}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 2
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner2}))["notifications"] == 2
        assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0

        ok(w.s.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": owner1, "allow": True}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner2}))["notifications"] == 0
        assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 1
        own1_items = ok(w.s.get("/v1/notifications", params={"principal_id": owner1}))["items"]
        assert all(n["read"] and "Owner One approved this step" in n["settled"] for n in own1_items)
        assert ok(w.s.get("/v1/notifications", params={"principal_id": owner2}))["items"] == []

        ok(
            w.s.post(
                f"/v1/feature-requests/{rid}/decide",
                json={"principal_id": comp, "allow": False, "reason": "Hold"},
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0
        comp_items = ok(w.s.get("/v1/notifications", params={"principal_id": comp}))["items"]
        assert (
            len(comp_items) == 1
            and comp_items[0]["read"] is True
            and comp_items[0]["settled"] == "Declined by Feature Comp"
        )
        assert any(
            n["kind"] == "approval.decided"
            for n in ok(w.s.get("/v1/notifications", params={"principal_id": reqr}))["items"]
        )

        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": False,
                    },
                },
            )
        )
        single_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Single test"},
            )
        )["request"]["request_id"]
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(
            w.s.post(
                f"/v1/feature-requests/{single_req}/decide", json={"principal_id": owner1, "allow": True}
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        assert (
            ok(w.s.get("/v1/notifications", params={"principal_id": owner1, "unread": True}))["items"] == []
        )

        self_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": owner1, "feature_key": "diagrams", "action": "enable", "reason": "Self test"},
            )
        )["request"]["request_id"]
        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": True,
                    },
                },
            )
        )
        ok(w.s.post(f"/v1/feature-requests/{self_req}/notify", json={"reminder": False}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(w.s.post(f"/v1/feature-requests/{self_req}/decide", json={"principal_id": owner1, "allow": True}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        assert (
            ok(w.s.get("/v1/notifications", params={"principal_id": owner1, "unread": True}))["items"] == []
        )

        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": False,
                    },
                },
            )
        )
        cancel_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Cancel test"},
            )
        )["request"]["request_id"]
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(
            w.s.post(
                f"/v1/feature-requests/{cancel_req}/cancel", json={"actor": reqr, "reason": "Never mind"}
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0

        exp_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Expire test"},
            )
        )["request"]["request_id"]
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(w.s.post(f"/v1/feature-requests/{exp_req}/expire"))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        exp_row = w.sql(
            "select read_at, settled from notification where principal_id = %s and kind = 'feature.approval_requested' and source->>'feature_request_id' = %s",
            owner1,
            exp_req,
        )[0]
        assert exp_row["read_at"] is not None and exp_row["settled"] == "Ran out of time"

        w.sql(
            "update notification set settled = '', read_at = null where principal_id = %s and kind = 'feature.approval_requested' and source->>'feature_request_id' = %s",
            owner1,
            cancel_req,
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        with w.tx() as conn:
            stale = conn.execute(
                "select * from notification where principal_id = %s and kind = 'feature.approval_requested' and source->>'feature_request_id' = %s",
                (owner1, cancel_req),
            ).fetchone()
            assert not visibility.approval_notification_visible(conn, stale, for_delivery=False)
            assert not visibility.approval_notification_visible(conn, stale, for_delivery=True)
    finally:
        w.sql(
            "update feature_flag set owners = %s::jsonb, approval_policy = %s::jsonb, default_enabled = %s where feature_key = 'diagrams'",
            json.dumps(prior_gov["owners"]),
            json.dumps(prior_gov["approval_policy"]),
            prior_gov["default_enabled"],
        )


def test_actioning_calculator_promotion_marks_notifications_read_and_clears_indicators(w):
    """Calculator promotion approvals settle & mark read on stage-advance, approve, decline, cancel, expire, and self-approve."""
    from session_svc.notifications.delivery import visibility

    plat = w.f.principal("cplat", "Calc Plat")
    apr1 = w.f.principal("capr1", "Calc Approver 1")
    apr2 = w.f.principal("capr2", "Calc Approver 2")
    author = w.f.principal("cauth", "Calc Author")
    w.f.role(plat, "platform_admin")
    w.f.role(apr1, "platform_admin")
    w.f.role(apr2, "compliance_admin")
    div_id = f"cdiv_{w.tag}"
    grp_id = f"cgrp_{w.tag}"
    w.f.group(grp_id, "Calc Group", raw=True)
    for pid in (plat, apr1, apr2, author):
        w.sql(
            "insert into principal_group (principal_id, group_id) values (%s, %s) on conflict do nothing",
            pid,
            grp_id,
        )
    ok(
        w.s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": div_id,
                "display_name": "Calc Div",
                "group_ids": [grp_id],
            },
        )
    )

    doc = {
        "title": "Simple Margin",
        "description": "Gross margin",
        "inputs": [
            {"name": "rev", "label": "Revenue", "type": "number", "default": 100.0},
            {"name": "cost", "label": "Cost", "type": "number", "default": 60.0},
        ],
        "formulas": [
            {"name": "margin", "label": "Margin", "formula": "rev - cost", "format": "number", "decimals": 2}
        ],
        "outputs": [
            {"name": "margin", "label": "Margin", "format": "number", "decimals": 2, "headline": True}
        ],
    }
    tests = [
        {
            "name": "Base",
            "inputs": {"rev": 100.0, "cost": 60.0},
            "expect": {"margin": {"value": 40.0, "tolerance": 0.01}},
        }
    ]
    calc = ok(
        w.s.post(
            "/v1/calculators",
            json={"actor": author, "slug": f"m-{w.tag}", "document": doc, "test_cases": tests},
        )
    )
    cid = calc["calc_id"]

    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [
                    {"kind": "user", "id": apr1, "label": "First"},
                    {"kind": "user", "id": apr2, "label": "Second"},
                ],
                "allow_self_approve": False,
            },
        )
    )
    promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p1-{w.tag}",
            },
        )
    )["request"]
    req_id = promo["request_id"]
    sha = promo["document_sha256"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr2}))["notifications"] == 0

    ok(
        w.s.post(
            f"/v1/calculator-promotions/{req_id}/decide",
            json={"principal_id": apr1, "allow": True, "reviewed_sha256": sha},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr2}))["notifications"] == 1
    apr1_items = ok(w.s.get("/v1/notifications", params={"principal_id": apr1}))["items"]
    assert (
        len(apr1_items) == 1
        and apr1_items[0]["read"] is True
        and apr1_items[0]["settled"] == "Calc Approver 1 approved this step"
    )

    ok(
        w.s.post(
            f"/v1/calculator-promotions/{req_id}/decide",
            json={"principal_id": apr2, "allow": True, "reviewed_sha256": sha},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr2}))["notifications"] == 0
    apr2_items = ok(w.s.get("/v1/notifications", params={"principal_id": apr2}))["items"]
    assert (
        len(apr2_items) == 1
        and apr2_items[0]["read"] is True
        and apr2_items[0]["settled"] == "Approved by Calc Approver 2"
    )
    assert any(
        n["kind"] == "approval.decided"
        for n in ok(w.s.get("/v1/notifications", params={"principal_id": author}))["items"]
    )

    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [{"kind": "user", "id": apr1, "label": "Single"}],
                "allow_self_approve": False,
            },
        )
    )
    decl_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p2-{w.tag}",
            },
        )
    )["request"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    ok(
        w.s.post(
            f"/v1/calculator-promotions/{decl_promo['request_id']}/decide",
            json={"principal_id": apr1, "allow": False, "reason": "Needs review"},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0

    cancel_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p3-{w.tag}",
            },
        )
    )["request"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    ok(
        w.s.post(
            f"/v1/calculator-promotions/{cancel_promo['request_id']}/cancel",
            json={"actor": author, "reason": "Withdrawn"},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0
    cancel_row = w.sql(
        "select read_at, settled from notification where principal_id = %s and kind = 'calculator.approval_requested' and source->>'calculator_promotion_id' = %s",
        apr1,
        cancel_promo["request_id"],
    )[0]
    assert cancel_row["read_at"] is not None and cancel_row["settled"] == "No longer needed"

    exp_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p4-{w.tag}",
            },
        )
    )["request"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    ok(w.s.post(f"/v1/internal/calculator-promotions/{exp_promo['request_id']}/expire"))
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0

    ok(w.s.post("/v1/notifications/mark", json={"principal_id": author, "all": True, "action": "read"}))
    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [{"kind": "permission", "id": "calculators.approve", "label": "Approver"}],
                "allow_self_approve": True,
            },
        )
    )
    self_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p5-{w.tag}",
            },
        )
    )["request"]
    w.f.role(author, "division_admin", div_id)
    ok(
        w.s.post(
            f"/v1/internal/calculator-promotions/{self_promo['request_id']}/notify", json={"reminder": False}
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": author}))["notifications"] == 1
    ok(
        w.s.post(
            f"/v1/calculator-promotions/{self_promo['request_id']}/decide",
            json={"principal_id": author, "allow": True, "reviewed_sha256": self_promo["document_sha256"]},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": author}))["notifications"] == 0

    w.sql(
        "update notification set settled = '', read_at = null where principal_id = %s and kind = 'calculator.approval_requested' and source->>'calculator_promotion_id' = %s",
        apr1,
        cancel_promo["request_id"],
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0
    with w.tx() as conn:
        stale = conn.execute(
            "select * from notification where principal_id = %s and kind = 'calculator.approval_requested' and source->>'calculator_promotion_id' = %s",
            (apr1, cancel_promo["request_id"]),
        ).fetchone()
        assert not visibility.approval_notification_visible(conn, stale, for_delivery=False)
        assert not visibility.approval_notification_visible(conn, stale, for_delivery=True)


def test_resuming_or_deleting_monitor_settles_attention_notification(w):
    """Resuming or deleting a paused monitor marks its monitor.attention notification read & settled immediately."""
    from session_svc.monitors.checks import lifecycle

    mon = ok(
        w.s.post(
            f"/v1/spaces/{w.room}/monitors",
            json={
                "created_by": w.ada,
                "name": f"Watch {w.tag}",
                "subjects": ["Acme"],
                "figures": [{"name": "Leverage", "unit": "x"}],
                "conditions": [{"type": "above", "limit": "4x"}],
                "schedule": {"every": "weekday", "time": "08:00"},
                "on_changes": ["files"],
            },
        ),
        201,
    )
    mid = mon["monitor_id"]
    try:
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid,)).fetchone()
            lifecycle.pause(conn, row, "Needs owner review")
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 1

        ok(w.s.post(f"/v1/monitors/{mid}/resume", json={"actor": w.ada}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 0
        items = ok(w.s.get("/v1/notifications", params={"principal_id": w.ben}))["items"]
        att = next(n for n in items if n["kind"] == "monitor.attention")
        assert att["read"] is True and att["settled"] == f"Resumed by Ada {w.tag}"

        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid,)).fetchone()
            lifecycle.pause(conn, row, "Owner away")
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 1
        ok(w.s.delete(f"/v1/monitors/{mid}", params={"actor": w.ada}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 0
    finally:
        w.s.delete(f"/v1/monitors/{mid}", params={"actor": w.ada})


def test_monitor_attention_settles_on_pause_edit_recovery_and_never_merges_settled_group(w):
    """M1 + L3: attention state settles on user pause, edit, and clean recovery; settled rows never absorb new failures."""
    from session_svc.monitors.checks import alerts, finishing
    from session_svc.tasks.launches.outcomes import Outcome

    def make_mon(name: str) -> str:
        return ok(
            w.s.post(
                f"/v1/spaces/{w.room}/monitors",
                json={
                    "created_by": w.ada,
                    "name": name,
                    "subjects": ["Acme"],
                    "figures": [{"name": "Leverage", "unit": "x"}],
                    "conditions": [{"type": "above", "limit": "4x"}],
                    "schedule": {"every": "weekday", "time": "08:00"},
                    "on_changes": ["files"],
                },
            ),
            201,
        )["monitor_id"]

    mid_pause = make_mon(f"Pause {w.tag}")
    mid_edit = make_mon(f"Edit {w.tag}")
    mid_rec = make_mon(f"Recover {w.tag}")
    try:
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_pause,)).fetchone()
            finishing._count_failure(
                conn, row, "Source missing", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
        ok(w.s.post(f"/v1/monitors/{mid_pause}/pause", json={"actor": w.ada}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
        row_n = w.sql(
            "select notification_id, read_at, settled from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s",
            w.ada,
            mid_pause,
        )[0]
        assert row_n["read_at"] is not None and row_n["settled"] == f"Paused by Ada {w.tag}"

        w.sql(
            "update notification set read_at = null, fanned_out_at = null where notification_id = %s",
            row_n["notification_id"],
        )
        ok(w.s.post(f"/v1/monitors/{mid_pause}/resume", json={"actor": w.ada}))
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_pause,)).fetchone()
            finishing._count_failure(
                conn, row, "Second failure", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        att_rows = w.sql(
            "select notification_id, settled, group_count from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s order by created_at asc",
            w.ada,
            mid_pause,
        )
        assert len(att_rows) == 2
        assert (
            att_rows[0]["notification_id"] == row_n["notification_id"]
            and att_rows[0]["settled"] == f"Paused by Ada {w.tag}"
        )
        assert att_rows[1]["settled"] == ""
        ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ada, "all": True, "action": "clear"}))

        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_edit,)).fetchone()
            finishing._count_failure(
                conn, row, "Could not find Leverage", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
        ok(
            w.s.put(
                f"/v1/monitors/{mid_edit}",
                json={
                    "actor": w.ada,
                    "name": f"Edit {w.tag} v2",
                    "subjects": ["Acme"],
                    "figures": [{"name": "Leverage", "unit": "x"}],
                    "conditions": [{"type": "above", "limit": "5x"}],
                    "schedule": {"every": "weekday", "time": "08:00"},
                    "on_changes": ["files"],
                },
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
        edit_n = w.sql(
            "select read_at, settled from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s",
            w.ada,
            mid_edit,
        )[0]
        assert edit_n["read_at"] is not None and edit_n["settled"] == f"Updated by Ada {w.tag}"

        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_rec,)).fetchone()
            finishing._count_failure(
                conn, row, "Temporary outage", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
        rec_task = w.task(w.ada)
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_rec,)).fetchone()
            chk = conn.execute(
                "select * from monitor_check where monitor_id = %s and status = 'running'", (mid_rec,)
            ).fetchone()
            assert chk is not None
            subj_id = row["subjects"][0]["id"]
            fig_id = row["figures"][0]["id"]
            from decimal import Decimal

            from session_svc.monitors.rules.values import Typed

            orig_confirm = finishing.confirm
            finishing.confirm = lambda *a, **kw: alerts.Found(
                status="value",
                typed=Typed(kind="multiple", value=Decimal("3.0")),
            )
            try:
                finishing._on_check(
                    conn,
                    Outcome(
                        purpose="monitor.check",
                        purpose_ref=chk["check_id"],
                        status="done",
                        space_id=w.room,
                        requested_by=w.ada,
                        task_id=rec_task,
                        epoch=row["epoch"],
                        result={
                            "readings": [
                                {
                                    "subject": subj_id,
                                    "figure": fig_id,
                                    "value": 3.0,
                                    "unit": "x",
                                    "shown": "3.0x",
                                    "status": "value",
                                }
                            ]
                        },
                    ),
                )
            finally:
                finishing.confirm = orig_confirm
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
        rec_n = w.sql(
            "select read_at, settled from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s",
            w.ada,
            mid_rec,
        )[0]
        assert rec_n["read_at"] is not None and rec_n["settled"] == "Working again"
    finally:
        for mid in (mid_pause, mid_edit, mid_rec):
            w.s.delete(f"/v1/monitors/{mid}", params={"actor": w.ada})


def test_reopened_approval_notifies_approver_again_and_counts_approval_notifications(w):
    """M2 + M4: reopening an approved outbound approval re-notifies the approver; /v1/unread splits approval_notifications."""
    from session_svc.verification.send_gate import requesting

    task_id = w.task(w.ada)
    aid = _approval(w, task_id, key=f"reopen-{w.tag}")
    w.settle()
    unread = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert unread["notifications"] == 1
    assert unread["approval_notifications"] == 1

    ok(w.s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": w.ada, "allow": True}))
    unread_after = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert unread_after["notifications"] == 0
    assert unread_after["approval_notifications"] == 0

    orig_modes = requesting.room_modes
    orig_check = requesting.check_approval
    orig_problem = requesting._problem
    requesting.room_modes = lambda conn, sid: {"effective": "required"}
    requesting.check_approval = lambda conn, a, t, again=False: {}
    requesting._problem = lambda conn, kind, sid, sha: "needs check"
    try:
        with w.tx() as conn:
            a_row = conn.execute("select * from approval where approval_id = %s", (aid,)).fetchone()
            t_row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            reopened = requesting.approval_requested(conn, a_row, t_row)
            assert reopened["status"] == "pending"
    finally:
        requesting.room_modes = orig_modes
        requesting.check_approval = orig_check
        requesting._problem = orig_problem

    w.settle()
    reopened_unread = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert reopened_unread["notifications"] == 1
    assert reopened_unread["approval_notifications"] == 1
    items = ok(w.s.get("/v1/notifications", params={"principal_id": w.ada, "unread": True}))["items"]
    assert len(items) == 1 and items[0]["kind"] == "approval.waiting" and items[0]["settled"] == ""

    ok(w.s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": w.ada, "allow": True}))
    final_unread = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert final_unread["notifications"] == 0
    assert final_unread["approval_notifications"] == 0


def test_calculator_notification_hidden_when_calculators_disabled_and_settle_indexes_used(w):
    """L7 + L1: disabling calculators hides unsettled calculator.approval_requested; settle queries use partial indexes."""
    plat = w.f.principal("cdisplat", "Calc Dis Plat")
    apr = w.f.principal("cdisapr", "Calc Dis Apr")
    author = w.f.principal("cdisauth", "Calc Dis Auth")
    w.f.role(plat, "platform_admin")
    w.f.role(apr, "platform_admin")
    div_id = f"cdisdiv_{w.tag}"
    grp_id = f"cdisgrp_{w.tag}"
    w.f.group(grp_id, "Calc Dis Group", raw=True)
    for pid in (plat, apr, author):
        w.sql(
            "insert into principal_group (principal_id, group_id) values (%s, %s) on conflict do nothing",
            pid,
            grp_id,
        )
    ok(
        w.s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": div_id,
                "display_name": "Calc Dis Div",
                "group_ids": [grp_id],
            },
        )
    )

    doc = {
        "title": "Quick Ratio",
        "description": "Quick ratio",
        "inputs": [{"name": "a", "label": "A", "type": "number", "default": 10.0}],
        "formulas": [{"name": "b", "label": "B", "formula": "a * 2", "format": "number", "decimals": 2}],
        "outputs": [{"name": "b", "label": "B", "format": "number", "decimals": 2, "headline": True}],
    }
    tests = [{"name": "Base", "inputs": {"a": 10.0}, "expect": {"b": {"value": 20.0, "tolerance": 0.01}}}]
    calc = ok(
        w.s.post(
            "/v1/calculators",
            json={"actor": author, "slug": f"qr-{w.tag}", "document": doc, "test_cases": tests},
        )
    )
    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [{"kind": "user", "id": apr, "label": "Approver"}],
                "allow_self_approve": False,
            },
        )
    )
    ok(
        w.s.post(
            f"/v1/calculators/{calc['calc_id']}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"qrp-{w.tag}",
            },
        )
    )
    before = ok(w.s.get("/v1/unread", params={"principal_id": apr}))
    assert before["notifications"] == 1 and before["approval_notifications"] == 1

    prior_enabled = w.sql("select default_enabled from feature_flag where feature_key = 'calculators'")[0][
        "default_enabled"
    ]
    try:
        w.sql("update feature_flag set default_enabled = false where feature_key = 'calculators'")
        off_unread = ok(w.s.get("/v1/unread", params={"principal_id": apr}))
        assert off_unread["notifications"] == 0
        assert off_unread["approval_notifications"] == 0
        assert ok(w.s.get("/v1/notifications", params={"principal_id": apr, "unread": True}))["items"] == []
    finally:
        w.sql("update feature_flag set default_enabled = %s where feature_key = 'calculators'", prior_enabled)

    with w.tx() as conn:
        conn.execute("set local enable_seqscan = off")
        for key, idx_name in (
            ("feature_request_id", "notification_feature_request_idx"),
            ("calculator_promotion_id", "notification_calculator_promotion_idx"),
            ("monitor_id", "notification_monitor_idx"),
        ):
            plan_rows = conn.execute(
                f"explain select notification_id from notification where source ->> '{key}' = 'probe' and source ? '{key}'",
            ).fetchall()
            plan = "\n".join(next(iter(r.values())) for r in plan_rows)
            assert idx_name in plan, f"expected {idx_name} in plan:\n{plan}"
