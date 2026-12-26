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


def _ok(r):
    assert r.status_code < 300, r.text
    return r.json()


class World:
    def __init__(self, apps) -> None:
        self.s, self.p = apps["session"], apps["policy"]
        self.tag = uuid.uuid4().hex[:6]
        t = self.tag
        for g in (f"open_{t}", f"deal_{t}"):
            _ok(self.s.post("/v1/groups", json={"group_id": g, "display_name": g, "allow_release": True}))
        for name, groups in {"ada": ["open", "deal"], "bix": ["open"], "cy": ["open"], "dee": ["open", "deal"], "eve": []}.items():
            _ok(self.s.post("/v1/principals", json={
                "principal_id": f"{name}_{t}", "display_name": f"{name.title()} {t}", "barrier": "public",
                "groups": [f"{g}_{t}" for g in groups],
            }))
        self.ada, self.ben, self.cy, self.dee, self.eve = (f"{n}_{t}" for n in ("ada", "bix", "cy", "dee", "eve"))
        self.deal = _ok(self.p.post("/v1/labels:intern", json={"all_of": [f"deal_{t}"], "any_of": []}))["label_id"]
        self.room = self.make_room("Q4 review", [self.ada, self.ben])
        self.desk = _ok(self.s.post("/v1/spaces", json={
            "kind": "division", "name": f"Desk {t}", "created_by": self.ada, "admission": [[f"open_{t}"]],
        }))["space_id"]
        for p in (self.ben, self.cy):
            _ok(self.s.post(f"/v1/spaces/{self.desk}/members", json={"principal_id": p, "added_by": self.ada}))
        self.settle()

    def make_room(self, name: str, members: list[str]) -> str:
        return _ok(self.s.post("/v1/spaces", json={"kind": "private", "name": name, "created_by": members[0], "members": members}))["space_id"]

    def job(self, name: str):
        from session_svc.app import db
        from session_svc.jobs import run_job

        return run_job(db, name)

    def settle(self) -> None:
        """Handle every event so far, however many batches that takes."""
        while self.job("notification-events"):
            pass

    def tx(self):
        from session_svc.app import db

        return db.tx()

    def say(self, who: str, text: str, room: str | None = None, thread: str | None = None) -> str:
        body = {"author": who, "body": {"text": text}, **({"thread_root_id": thread} if thread else {})}
        return _ok(self.s.post(f"/v1/spaces/{room or self.room}/messages", json=body))["message_id"]

    def news(self, who: str, **params) -> list[dict]:
        self.settle()
        return _ok(self.s.get("/v1/notifications", params={"principal_id": who, **params}))["items"]

    def badge(self, who: str, room: str | None = None) -> dict:
        self.settle()
        rooms = {r["space_id"]: r for r in _ok(self.s.get("/v1/unread", params={"principal_id": who}))["rooms"]}
        return rooms.get(room or self.room, {"unread": 0, "mentions": 0})

    def prefs(self, who: str, **kw) -> dict:
        return _ok(self.s.put("/v1/notification-settings", json={"principal_id": who, **kw}))

    def read(self, who: str, room: str | None = None, **kw) -> dict:
        return _ok(self.s.post(f"/v1/spaces/{room or self.room}/read-state", json={"principal_id": who, **kw}))

    def task(self, who: str, room: str | None = None, thread_root_id: str | None = None) -> str:
        payload: dict = {"space_id": room or self.room, "requested_by": who, "agent_role": "lead"}
        if thread_root_id:
            payload["thread_root_id"] = thread_root_id
        return _ok(self.s.post("/v1/tasks", json=payload))["task_id"]


@pytest.fixture(scope="module")
def _agents(apps):
    # The suite shares one database, so this is the same definition the other files use.
    tools = ["store1.search", "store1.get", "docs.search", "sandbox.*", "actions.email_send"]
    _ok(apps["session"].post("/v1/agent-definitions", json={"role": "lead", "version": 1, "tools": tools}))


@pytest.fixture()
def w(apps, _agents) -> World:
    return World(apps)


# ------------------------------------------------------------------ what makes a notification
def test_mentions_reach_only_people_who_can_open_the_message(w):
    mid = w.say(w.ada, f"@{w.ben} and @{w.cy} please look. @{w.ada} too")
    [n] = w.news(w.ben)
    assert n["kind"] == "mention" and n["title"] == f"Ada {w.tag} mentioned you in Q4 review"
    assert n["link"] == f"/spaces/{w.room}/messages/{mid}" and "please look" in n["body"]
    assert w.news(w.cy) == [] and w.news(w.ada) == []  # not in the room; never about yourself

    # Someone who joins later sees neither the notification nor a count, even when named before.
    _ok(w.s.post(f"/v1/spaces/{w.room}/members", json={"principal_id": w.cy, "added_by": w.ada}))
    assert w.news(w.cy) == [] and w.badge(w.cy)["mentions"] == 0
    w.say(w.ada, f"@{w.cy} welcome")
    assert len(w.news(w.cy)) == 1

    # Leaving the room takes the news away again.
    _ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert w.news(w.ben) == []
    assert _ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 0


def test_names_are_matched_as_whole_words_and_the_longest_wins():
    from session_svc.notify_events import mentioned

    people = [{"principal_id": "ben", "display_name": "Ben"}, {"principal_id": "ben2", "display_name": "Ben Okafor"}]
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
    # Once read, the next reply is news again.
    _ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ada, "ids": [got["reply"]["notification_id"]]}))
    w.say(w.ben, "Fourth", thread=root)
    assert [n["title"] for n in w.news(w.ada, unread=True) if n["kind"] == "reply"] == [f"Bix {w.tag} replied to you in Q4 review"]


def _file(w, owner: str, name: str, labels: list[int]) -> str:
    """A file owned by a person, as the upload code would store it."""
    aid = f"art_{uuid.uuid4().hex[:12]}"
    with w.tx() as conn:
        epoch = conn.execute("select current_epoch from space where space_id = %s", (w.room,)).fetchone()["current_epoch"]
        conn.execute(
            """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, uploaded_by, series_id)
               values (%s, %s, %s, %s, 'file:///x', 'file', %s, %s, %s)""",
            (aid, w.room, epoch, labels, name, owner, aid),
        )
    return aid


def _comment(w, author: str, aid: str, text: str) -> None:
    with w.tx() as conn:
        a = conn.execute("select * from artifact where artifact_id = %s", (aid,)).fetchone()
        conn.execute(
            """insert into artifact_comment (comment_id, artifact_id, series_id, space_id, epoch, label_ids, author, body)
               values (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (f"cmt_{uuid.uuid4().hex[:12]}", aid, a["series_id"], w.room, a["epoch"], a["label_ids"], author, text),
        )


def test_comments_on_your_file_group_and_a_lost_label_hides_the_name(w):
    room2 = w.make_room("Deal room", [w.ada, w.dee])
    w.room = room2
    aid = _file(w, w.ada, "Q4 memo.docx", [w.deal])
    for i in range(4):
        _comment(w, w.dee, aid, f"note {i}")
    _comment(w, w.ada, aid, "my own")
    [n] = w.news(w.ada)
    assert n["title"] == "4 new comments on Q4 memo.docx" and n["count"] == 4 and n["body"] == "note 3"
    assert "Q4 memo" in w.news(w.dee)[0]["title"]  # she commented before, so Ada's comment is an answer to her
    # Ada loses access to the deal: the line that names the file is gone, and nothing says so.
    _ok(w.s.post("/v1/entitlements/events", json={"principal_id": w.ada, "group_id": f"deal_{w.tag}", "op": "remove"}))
    assert w.news(w.ada) == [] and _ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0


def _approval(w, task: str, key: str = "k") -> str:
    return _ok(w.s.post("/v1/approvals", json={
        "task_id": task, "tool": "actions.email_send", "args_digest": f"sha256:{key}",
        "summary": {"action": "Send email", "to": ["cfo"], "subject": "Q4 numbers"},
    }))["approval_id"]


def test_an_approval_tells_who_can_decide_it_and_settles_for_everyone_else(w):
    comp = f"comp_{w.tag}"
    _ok(w.s.post("/v1/principals", json={"principal_id": comp, "display_name": "Compliance", "is_compliance": True, "groups": []}))
    pol = _ok(w.s.post("/v1/approval-policies", json={
        "actor": comp, "name": f"Two eyes {w.tag}", "owner_tier": "compliance", "tool_pattern": "actions.email_send",
        "space_id": w.room, "stages": [{"role": "requester"}, {"role": "peer"}],
    }))
    try:
        apr = _approval(w, w.task(w.ada))
        [mine] = w.news(w.ada)
        assert mine["category"] == "approvals" and mine["severity"] == "action" and "send an email" in mine["title"]
        assert mine["link"] == f"/inbox/{apr}" and "Q4 numbers" in mine["body"]
        assert w.news(w.ben) == []  # not his turn yet
        _ok(w.s.post(f"/v1/approvals/{apr}/decide", json={"principal_id": w.ada, "allow": True}))
        [bens] = w.news(w.ben)
        assert bens["category"] == "approvals" and not bens["read"]
        assert [n["read"] for n in w.news(w.ada)] == [True]  # her step is done
        _ok(w.s.post(f"/v1/approvals/{apr}/decide", json={"principal_id": w.ben, "allow": False, "reason": "Too early"}))
        [bens] = w.news(w.ben)
        assert bens["read"] and bens["settled"] == f"Declined by Bix {w.tag}"
        told = next(n for n in w.news(w.ada) if n["kind"] == "approval.decided")
        assert told["title"] == f"Bix {w.tag} declined the request to send an email in Q4 review" and told["body"] == "Too early"
    finally:
        w.s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": comp})


def test_chat_completions_use_room_unread_dots_and_only_unwatched_failures_notify(w):
    from session_svc.live import hub

    def finish(answer: str = "Done", thread_root_id: str | None = None, **kw) -> str:
        t = w.task(w.ada, thread_root_id=thread_root_id)
        msg_body: dict = {"author": w.ada, "kind": "task", "body": {"prompt": "What moved?"}, "task_id": t}
        if thread_root_id:
            msg_body["thread_root_id"] = thread_root_id
        _ok(w.s.post(f"/v1/spaces/{w.room}/messages", json=msg_body))
        _ok(w.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": answer}, **kw}))
        return t

    # Routine top-level same-room chat completions never create inbox notifications (whether watching or away);
    # the room's unread count drives the per-chat indicator dot instead.
    hub.update_presence(w.room, w.ada, "Ada", online=True, client_id="c1")
    finish()
    finish("Watched failure", failed=True)
    assert w.news(w.ada) == []
    hub.update_presence(w.room, w.ada, "Ada", online=False, client_id="c1")
    finish()
    assert w.news(w.ada) == []
    assert w.badge(w.ada)["unread"] >= 1
    finish("It broke", failed=True)
    [bad] = w.news(w.ada)
    assert bad["kind"] == "task.failed"
    assert bad["title"] == "Work you asked for didn’t finish in Q4 review" and bad["body"] == "You asked: What moved?"
    assert w.news(w.ben) == []

    # Thread answers finished while away DO notify (top-level room unread counts skip thread replies).
    root = w.say(w.ada, "Thread starter")
    finish("Thread answer", thread_root_id=root)
    thread_notifs = [n for n in w.news(w.ada) if n["kind"] == "task.finished"]
    assert len(thread_notifs) == 1
    assert thread_notifs[0]["space_id"] == w.room
    assert thread_notifs[0]["title"] == "Your answer is ready in Q4 review"

    # Redirected answers (room changed mid-run -> delivered to personal workspace) DO notify even while watching origin.
    hub.update_presence(w.room, w.ada, "Ada", online=True, client_id="c1")
    t_redir = w.task(w.ada)
    _ok(w.s.post(f"/v1/spaces/{w.room}/messages", json={"author": w.ada, "kind": "task", "body": {"prompt": "Redirected?"}, "task_id": t_redir}))
    # Bump room epoch by adding a member mid-run so deliver redirects to Ada's personal workspace.
    _ok(w.s.post(f"/v1/spaces/{w.room}/members", json={"principal_id": w.cy, "added_by": w.ada}))
    _ok(w.s.post(f"/v1/tasks/{t_redir}/deliver", json={"body": {"text": "Moved to personal"}}))
    redir_notifs = [n for n in w.news(w.ada) if n["kind"] == "task.finished" and n["space_id"] != w.room]
    assert len(redir_notifs) == 1
    assert "Your answer is ready" in redir_notifs[0]["title"]
    assert redir_notifs[0]["body"] == "You asked: Redirected?"
    hub.update_presence(w.room, w.ada, "Ada", online=False, client_id="c1")


def test_one_bad_event_does_not_stop_the_rest(w, monkeypatch):
    from session_svc import notify_events

    real = notify_events._HANDLERS["message.posted"]
    bad = w.say(w.ada, f"@{w.ben} one")

    def flaky(conn, e):
        if e["ref_id"] == bad:
            conn.execute("select 1 / 0")
        real(conn, e)

    monkeypatch.setitem(notify_events._HANDLERS, "message.posted", flaky)
    w.say(w.ada, f"@{w.ben} two")
    assert ["two" in n["body"] for n in w.news(w.ben)] == [True]


# ------------------------------------------------------------------ read state
def test_room_counts_never_include_what_you_cannot_open(w):
    assert w.badge(w.ben) == {"unread": 0, "mentions": 0}
    first = w.say(w.ada, "one")
    w.say(w.ben, "mine doesn't count")
    second = w.say(w.ada, f"two @{w.ben}")
    w.say(w.ada, "in a thread", thread=first)
    assert (w.badge(w.ben)["unread"], w.badge(w.ben)["mentions"]) == (2, 1)
    with w.tx() as conn:  # an answer built on the deal: Ben can't open it, so he must not learn it is there
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
               select %s, space_id, current_epoch, 'agent:lead', 'agent', '{"text": "x"}', %s from space where space_id = %s""",
            (f"msg_{uuid.uuid4().hex[:12]}", [w.deal], w.room),
        )
    assert w.badge(w.ben)["unread"] == 2

    # Reading up to a message leaves what came after it.
    assert w.read(w.ben, message_id=first)["unread"] == 1
    assert w.badge(w.ben)["mentions"] == 1
    assert w.read(w.ben, message_id=second) | {"last_read_at": None} == {
        "space_id": w.room, "muted": False, "marked_unread": False, "last_read_at": None, "unread": 0, "mentions": 0,
    }
    assert [n["read"] for n in w.news(w.ben)] == [True]  # reading the message read its notification
    # An older tab reporting late can't move the mark back; marking unread can.
    w.read(w.ben, message_id=first)
    assert w.badge(w.ben)["unread"] == 0
    back = w.read(w.ben, message_id=second, unread=True)
    assert back["unread"] == 1 and back["marked_unread"]
    # A late joiner starts from zero and hears only what comes after.
    _ok(w.s.post(f"/v1/spaces/{w.room}/members", json={"principal_id": w.cy, "added_by": w.ada}))
    assert w.badge(w.cy)["unread"] == 0
    assert w.s.post(f"/v1/spaces/{w.room}/read-state", json={"principal_id": w.cy, "message_id": first, "unread": True}).status_code == 404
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
    from session_svc.read_state import CAP

    out = _ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))
    assert [r["unread"] for r in out["rooms"] if r["space_id"] in rooms] == [CAP] * 25  # stops counting at "99+"


def test_the_list_pages_filters_clears_and_marks_all(w):
    from session_svc.notify import notify

    with w.tx() as conn:
        for i in range(7):
            notify(conn, [w.ben], kind="monitor.alert" if i % 2 else "grid.finished", title=f"n{i}", severity="alert" if i % 2 else "info")
    page = _ok(w.s.get("/v1/notifications", params={"principal_id": w.ben, "limit": 3}))
    rest = _ok(w.s.get("/v1/notifications", params={"principal_id": w.ben, "limit": 10, "before": page["next"]}))
    assert len(page["items"]) == 3 and rest["next"] is None
    assert len({n["notification_id"] for n in page["items"] + rest["items"]}) == 7
    assert {n["category"] for n in w.news(w.ben, category="alerts")} == {"alerts"} and len(w.news(w.ben, category="alerts")) == 3
    one = page["items"][0]["notification_id"]
    # Nobody can touch somebody else's.
    assert _ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ada, "ids": [one], "action": "clear"})) == {"changed": 0}
    _ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ben, "ids": [one], "action": "clear"}))
    _ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ben, "all": True}))
    left = w.news(w.ben)
    assert len(left) == 6 and all(n["read"] for n in left)


# ------------------------------------------------------------------ preferences
def test_quiet_hours_cross_midnight_and_follow_the_persons_clock():
    from session_svc.notify_prefs import quiet_until

    pref = {"quiet_enabled": True, "quiet_start": time(19), "quiet_end": time(7), "time_zone": "America/New_York"}
    ny = ZoneInfo("America/New_York")
    assert quiet_until(pref, datetime(2026, 1, 5, 22, tzinfo=ny)) == datetime(2026, 1, 6, 7, tzinfo=ny)
    assert quiet_until(pref, datetime(2026, 1, 6, 3, tzinfo=ny)) == datetime(2026, 1, 6, 7, tzinfo=ny)
    assert quiet_until(pref, datetime(2026, 1, 6, 12, tzinfo=ny)) is None
    # The night the clocks go forward it still ends at 7:00 on the wall.
    end = quiet_until(pref, datetime(2026, 3, 7, 23, tzinfo=ny))
    assert end.astimezone(ny).strftime("%d %H:%M") == "08 07:00" and end == datetime(2026, 3, 8, 11, tzinfo=UTC)


def test_the_brief_keeps_its_wall_clock_time_across_clock_changes():
    from session_svc.notify_prefs import next_brief

    ny = ZoneInfo("America/New_York")
    pref = {"brief_enabled": True, "brief_days": [1, 2, 3, 4, 5], "brief_time": time(8), "time_zone": "America/New_York"}
    friday = datetime(2026, 3, 6, 8, 1, tzinfo=ny)
    monday = next_brief(pref, friday)
    assert monday == datetime(2026, 3, 9, 12, tzinfo=UTC)  # 8:00 in summer time, an hour earlier in UTC
    every = {**pref, "brief_days": [7], "brief_time": time(2, 30)}
    skipped = next_brief(every, datetime(2026, 3, 7, 12, tzinfo=ny)).astimezone(ny)
    assert skipped.strftime("%d %H:%M") == "08 03:30"  # 2:30 doesn't exist that night
    first = next_brief({**every, "brief_time": time(1, 30)}, datetime(2026, 10, 31, 12, tzinfo=ny))
    assert first == datetime(2026, 11, 1, 5, 30, tzinfo=UTC)  # 1:30 happens twice; the first one
    assert next_brief({**every, "brief_time": time(1, 30)}, first).astimezone(ny).date().isoformat() == "2026-11-08"


def test_settings_are_validated_merged_and_the_time_zone_is_offered_once(w):
    got = _ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))
    assert got["channels"] == [] and got["push_key"] is None and not got["brief_enabled"]  # nothing set up here
    on = {c["id"]: c["channels"] for c in got["categories"]}
    assert on["approvals"]["push"] and on["alerts"]["push"] and not on["mentions"]["push"]
    w.prefs(w.ben, time_zone="Europe/London", only_if_unset=True)
    assert w.prefs(w.ben, time_zone="Asia/Tokyo", only_if_unset=True)["time_zone"] == "Europe/London"
    w.prefs(w.ben, channels={"mentions": {"email": True}})
    both = {c["id"]: c["channels"] for c in w.prefs(w.ben, channels={"mentions": {"push": True}})["categories"]}
    assert both["mentions"]["email"] and both["mentions"]["push"]
    for bad in ({"time_zone": "Mars/Base"}, {"brief_time": "8am"}, {"brief_days": [8]}, {"channels": {"nope": {"push": True}}}, {"brief_enabled": True, "brief_days": []}):
        assert w.s.put("/v1/notification-settings", json={"principal_id": w.ben, **bad}).status_code in (400, 422), bad
    assert w.s.get("/v1/notification-settings", params={"principal_id": "nobody"}).status_code == 404


# ------------------------------------------------------------------ delivery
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
    monkeypatch.setenv("CONCLAVE_VAPID_PRIVATE_KEY", b64(vapid.private_numbers().private_value.to_bytes(32, "big")))
    monkeypatch.setenv("CONCLAVE_VAPID_SUBJECT", "mailto:ops@firm.example")
    monkeypatch.setenv("CONCLAVE_PUSH_HOSTS", "127.0.0.1")
    monkeypatch.setenv("CONCLAVE_PUBLIC_URL", "https://conclave.firm.example")
    browser, auth = ec.generate_private_key(ec.SECP256R1()), b"0123456789abcdef"
    point = browser.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    class Push:
        seen, answers = _Sink.seen, _Sink.answers

        def subscribe(self, who: str, path: str = "/one"):
            return w.s.post("/v1/push-subscriptions", json={
                "principal_id": who, "endpoint": f"http://127.0.0.1:{server.server_port}{path}", "p256dh": b64(point), "auth": b64(auth),
            })

        def go(self) -> list[dict]:
            """Everything due goes out; returns what the browser would show."""
            from session_svc.notify_delivery import wait_for_sends

            self.seen.clear()
            w.settle()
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

            def hkdf(s, ikm, info, n):
                return HKDF(algorithm=hashes.SHA256(), length=n, salt=s, info=info).derive(ikm)

            ikm = hkdf(auth, browser.exchange(ec.ECDH(), theirs), b"WebPush: info\x00" + point + server_raw, 32)
            plain = AESGCM(hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)).decrypt(
                hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12), record, None
            )
            assert plain.endswith(b"\x02")
            return json.loads(plain[:-1])

    yield Push()
    server.shutdown()


def _alert(w, who: str, title: str = "Headroom fell", **kw) -> None:
    from session_svc.notify import notify

    with w.tx() as conn:
        assert notify(conn, [who], kind="monitor.alert", severity="alert", title=title, body="From 12.4% to 9.1%", **kw)


def _due(w) -> None:
    with w.tx() as conn:
        conn.execute("update notification_delivery set next_attempt_at = now() where status = 'queued'")


def test_push_is_encrypted_sent_once_and_carries_no_content(w, push):
    assert _ok(push.subscribe(w.ben))
    _alert(w, w.ben, space_id=w.room)
    [shown] = push.go()
    assert shown == {"title": "Headroom fell", "body": "", "link": "/notifications", "tag": shown["tag"], "urgent": True}
    head = push.seen[0][1]
    assert head["Authorization"].startswith("vapid t=") and head["Content-Encoding"] == "aes128gcm" and head["Urgency"] == "high"
    assert push.go() == []  # once, however often the jobs run

    # Two replicas claiming at the same moment share the work instead of doubling it.
    from session_svc.app import db
    from session_svc.notify_delivery import claim

    for i in range(3):
        _alert(w, w.ben, title=f"a{i}")
    w.job("notification-fanout")
    with db.tx() as one, db.tx() as two:
        a, b = claim(one, ["push"], 2), claim(two, ["push"], 10)
        assert len(a) == 2 and len(b) == 1 and not {x["delivery_id"] for x in a} & {x["delivery_id"] for x in b}


def test_push_retries_with_back_off_and_forgets_dead_browsers(w, push):
    _ok(push.subscribe(w.ben))
    push.answers.append(503)
    _alert(w, w.ben)
    push.go()
    with w.tx() as conn:
        d = conn.execute("select * from notification_delivery where principal_id = %s", (w.ben,)).fetchone()
    assert d["status"] == "queued" and d["error"] == "push service answered 503" and d["next_attempt_at"] > datetime.now(UTC)
    assert push.go() == []
    _due(w)
    push.answers.append(410)
    push.go()
    with w.tx() as conn:
        assert conn.execute("select 1 from push_subscription where principal_id = %s", (w.ben,)).fetchone() is None
    assert _ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["channels"][0]["reachable"] is False


def test_a_sender_that_died_is_taken_over_and_its_late_answer_ignored(w, push):
    from session_svc.app import db
    from session_svc.notify_delivery import claim, record_result

    _ok(push.subscribe(w.ben))
    _alert(w, w.ben)
    w.job("notification-fanout")
    with db.tx() as conn:
        [first] = claim(conn, ["push"], 5)
    with db.tx() as conn:
        assert claim(conn, ["push"], 5) == []
        conn.execute("update notification_delivery set lease_until = now() - interval '1 second' where delivery_id = %s", (first["delivery_id"],))
    with db.tx() as conn:
        [again] = claim(conn, ["push"], 5)
        assert again["delivery_id"] == first["delivery_id"] and again["attempt"] == 2
        assert record_result(conn, first["delivery_id"], first["attempt"], ok=False, error="late") is None
        assert record_result(conn, again["delivery_id"], again["attempt"], ok=True) == "sent"


def test_access_is_checked_again_right_before_sending(w, push):
    _ok(push.subscribe(w.ben))
    w.prefs(w.ben, channels={"mentions": {"push": True}})
    w.say(w.ada, f"@{w.ben} secret words")
    w.settle()
    w.job("notification-fanout")
    _ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert push.go() == []
    with w.tx() as conn:
        assert conn.execute("select error from notification_delivery where principal_id = %s", (w.ben,)).fetchone()["error"] == "no access"
    # Read in the app first: nothing to send either.
    room = w.make_room("Other", [w.ada, w.ben])
    w.say(w.ada, f"@{w.ben} hello", room=room)
    w.settle()
    w.job("notification-fanout")
    w.read(w.ben, room=room)
    assert push.go() == []


def test_bodies_leave_only_when_the_firm_allows_and_nothing_is_restricted(w, push):
    from session_svc.app import db

    admin = f"adm_{w.tag}"
    _ok(w.s.post("/v1/principals", json={"principal_id": admin, "display_name": "Admin", "groups": []}))
    _ok(w.s.post("/v1/roles", json={"principal_id": admin, "role": "platform_admin", "scope_id": "*"}))
    assert w.s.patch("/v1/notification-channels/push", json={"actor": w.ben, "allow_body": True}).status_code == 403
    _ok(push.subscribe(w.dee))
    with db.tx() as conn:
        conn.execute("insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1) on conflict do nothing", (w.desk, w.dee))
    private = w.make_room("Private", [w.ada, w.dee])
    try:
        out = _ok(w.s.patch("/v1/notification-channels/push", json={"actor": admin, "allow_body": True, "allow_decisions": True}))
        ch = next(c for c in out["channels"] if c["channel"] == "push")
        assert ch["allow_body"] and not ch["allow_decisions"] and ch["state"] == "ready"  # buttons are for Slack and Teams only
        bodies = {}
        for name, kw in {"desk": {"space_id": w.desk}, "private": {"space_id": private}, "deal": {"space_id": w.desk, "label_ids": [w.deal]}}.items():
            _alert(w, w.dee, title=name, **kw)
        for m in push.go():
            bodies[m["title"]] = m["body"]
        assert bodies == {"desk": "From 12.4% to 9.1%", "private": "", "deal": ""}
        # Off for the firm: gone from settings, nothing queued, nothing sent.
        _ok(w.s.patch("/v1/notification-channels/push", json={"actor": admin, "enabled": False}))
        assert _ok(w.s.get("/v1/notification-settings", params={"principal_id": w.dee}))["channels"] == []
        _alert(w, w.dee, title="late")
        assert push.go() == [] and push.subscribe(w.dee).status_code == 409
    finally:
        _ok(w.s.patch("/v1/notification-channels/push", json={"actor": admin, "enabled": True, "allow_body": False}))


def test_quiet_hours_hold_back_and_then_gather(w, push):
    _ok(push.subscribe(w.ben))
    now = datetime.now(UTC)
    window = {"quiet_enabled": True, "quiet_start": f"{now - timedelta(hours=1):%H:%M}", "quiet_end": f"{now + timedelta(hours=1):%H:%M}", "time_zone": "UTC"}
    w.prefs(w.ben, channels={"other": {"push": True}}, **window)
    from session_svc.notify import notify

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
    from session_svc.webpush import endpoint_ok

    assert endpoint_ok("https://fcm.googleapis.com/fcm/send/abc") and endpoint_ok("https://web.push.apple.com/abc")
    for bad in (
        "https://169.254.169.254/latest", "http://fcm.googleapis.com/x", "https://fcm.googleapis.com.evil.example/x",
        "https://user@fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x", "https://localhost/x", "nonsense",
    ):
        assert not endpoint_ok(bad), bad


def test_encryption_matches_the_published_example():
    """RFC 8291, appendix A."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from session_svc.webpush import _unb64, encrypt

    key = ec.derive_private_key(int.from_bytes(_unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1())
    out = encrypt(
        b"When I grow up, I want to be a watermelon",
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "BTBZMqHH6r4Tts7J_aSIgg",
        salt=_unb64("DGv6ra1nlYgDCS1FRnbzlw"), key=key,
    )
    assert out == _unb64(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95b"
        "Qpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )


# ------------------------------------------------------------------ email
@pytest.fixture()
def mailbox(monkeypatch):
    from session_svc import mailer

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
        "CONCLAVE_SMTP_HOST": "mail.firm.example", "CONCLAVE_SMTP_PORT": "25", "CONCLAVE_SMTP_TLS": "none",
        "CONCLAVE_EMAIL_FROM": "Conclave <conclave@firm.example>", "CONCLAVE_EMAIL_DOMAIN": "firm.example",
        "CONCLAVE_PUBLIC_URL": "https://conclave.firm.example",
    }.items():
        monkeypatch.setenv(k, v)
    return sent


def _mail(w, mailbox) -> list:
    from session_svc.notify_delivery import wait_for_sends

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
    assert _ok(w.s.post("/v1/notifications/unsubscribe", json={"token": token})) == {"what": "email"}
    w.say(w.ada, f"@{w.ben} again")
    assert _mail(w, mailbox) == []
    assert w.s.post("/v1/notifications/unsubscribe", json={"token": "x" * 43}).status_code == 404


def test_mail_goes_only_to_the_firms_own_domain(monkeypatch):
    from session_svc.mailer import address_of

    monkeypatch.setenv("CONCLAVE_EMAIL_DOMAIN", "firm.example")
    assert address_of({"principal_id": "ben", "upn": None}) == "ben@firm.example"
    assert address_of({"principal_id": "x1", "upn": "ben.o@firm.example"}) == "ben.o@firm.example"
    assert address_of({"principal_id": "ben@evil.example", "upn": "ben@evil.example"}) is None
    assert address_of({"principal_id": "a b, c", "upn": None}) is None


# ------------------------------------------------------------------ the morning brief
def _brief(w, who: str) -> dict[str, list[str]]:
    w.settle()
    b = _ok(w.s.get("/v1/morning-brief", params={"principal_id": who}))
    return {s["id"]: [x["text"] for x in s["lines"]] for s in b["sections"]}


def test_the_brief_shows_only_what_the_person_can_open_now(w):
    apr = _approval(w, w.task(w.ben))
    w.say(w.ada, f"@{w.ben} see this")
    _alert(w, w.ben, title="Headroom fell", space_id=w.room, link="/monitors/m1")
    t = w.task(w.ben)
    _ok(w.s.post(f"/v1/spaces/{w.room}/messages", json={"author": w.ben, "kind": "task", "body": {"prompt": "Summarise Q4"}, "task_id": t}))
    _ok(w.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": "Done"}}))
    b = _brief(w, w.ben)
    assert b == {
        "waiting": ["Approve or decline: send an email in Q4 review"], "alerts": ["Headroom fell"],
        "mentions": [f"Ada {w.tag} mentioned you in Q4 review"], "finished": ["An answer is ready in Q4 review: “Summarise Q4”"],
    }
    full = _ok(w.s.get("/v1/morning-brief", params={"principal_id": w.ben}))
    assert full["sections"][0]["lines"][0]["link"] == f"/inbox/{apr}"
    assert full["headline"] == "1 approval waiting, 1 alert, 1 unread mention and 1 piece of finished work."
    assert full["sections"][3]["lines"][0]["safe"] == "An answer is ready in Q4 review"  # the question stays inside
    assert _brief(w, w.cy) == {}
    _ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert "Q4 review" not in str(_brief(w, w.ben))


def test_the_brief_lists_schedules_and_monitors(w):
    from conclave_policy import viewer_permitted
    from session_svc.app import db
    from session_svc.brief import _SECTIONS, Reader, cron_times

    ny = ZoneInfo("America/New_York")
    day = datetime(2026, 3, 9, 0, 0, tzinfo=ny)
    assert [t.strftime("%H:%M") for t in cron_times("30 8,16 * * 1-5", ny, day, day + timedelta(days=1))] == ["08:30", "16:30"]
    assert cron_times("0 9 * * 0", ny, day, day + timedelta(days=1)) == []
    assert len(cron_times("0 9 9 * 0", ny, day, day + timedelta(days=1))) == 1  # day of month or day of week, as cron does
    now = datetime.now(UTC).replace(hour=10, minute=0)
    with db.tx() as conn:
        # The monitors feature owns this table; a stand-in with the columns the brief reads.
        conn.execute("create temp table monitor (monitor_id text, space_id text, epoch int, label_ids int[], name text, state text, next_check_at timestamptz) on commit drop")
        for i, state, labels, epoch in [("m1", "attention", [], 9), ("m2", "watching", [], 9), ("m3", "attention", [w.deal], 9), ("m4", "attention", [], 0)]:
            conn.execute("insert into monitor values (%s, %s, %s, %s, %s, %s, %s)", (i, w.room, epoch, labels, f"Mon {i}", state, now + timedelta(hours=2)))
        r = Reader(w.ben, viewer_permitted(conn, w.ben), now, now - timedelta(days=1), ZoneInfo("UTC"))
        assert [x.link for x in _SECTIONS["monitors"][2](conn, r)] == ["/monitors/m1"]  # not the deal's, nor from before he joined
        assert [x.text for x in _SECTIONS["today"][2](conn, r)] == ["12:00 Monitor: Mon m2"]


def _brief_due(w, who: str, at: datetime | None = None) -> None:
    with w.tx() as conn:
        conn.execute("update notification_preference set next_brief_at = %s where principal_id = %s", (at or datetime.now(UTC) - timedelta(minutes=1), who))


def test_the_brief_is_sent_once_a_day_and_not_when_it_is_far_too_late(w, mailbox):
    w.prefs(w.ben, brief_enabled=True, brief_days=[1, 2, 3, 4, 5, 6, 7], time_zone="UTC", brief_channels=["email"], brief_when_empty="none")
    _brief_due(w, w.ben)
    w.job("morning-brief")
    assert _mail(w, mailbox) == [] and w.news(w.ben) == []  # nothing to say, and he prefers silence then
    with w.tx() as conn:
        conn.execute("delete from morning_brief where principal_id = %s", (w.ben,))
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
    _brief_due(w, w.ben)  # a clock change, a moved time or a second replica
    w.job("morning-brief")
    assert _mail(w, mailbox) == []
    assert [n["kind"] for n in w.news(w.ben) if n["kind"] == "brief"] == ["brief"]
    _ok(w.s.post("/v1/notifications/unsubscribe", json={"token": m["List-Unsubscribe"].strip("<>").split("t=")[1]}))
    assert _ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["brief_channels"] == []


def test_the_stop_switch_holds_everything_that_leaves_the_app(w, push):
    from session_svc.app import db

    _ok(push.subscribe(w.ben))
    _alert(w, w.ben)
    with db.tx() as conn:
        conn.execute("insert into platform_config (actions_frozen, changed_by, reason) values (true, 'test', 'freeze')")
    try:
        assert push.go() == []
    finally:
        with db.tx() as conn:
            conn.execute("insert into platform_config (actions_frozen, changed_by, reason) values (false, 'test', 'unfreeze')")
    assert len(push.go()) == 1


# ------------------------------------------------------------------ live
def test_the_personal_stream_says_what_changed_and_never_what_it_says(w):
    import asyncio

    from session_svc.app import db
    from session_svc.notifications_api import build_notifications_router

    endpoint = next(r.endpoint for r in build_notifications_router(db).routes if getattr(r, "path", "") == "/v1/me/live-stream")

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
    from session_svc import notify_delivery as nd
    from session_svc import notify_events as ne
    from session_svc.notify import notify

    # 1) Revoked compliance_admin stops seeing, counting, and delivering pending approval.waiting notifications.
    comp = f"comp_{w.tag}"
    _ok(w.s.post("/v1/principals", json={"principal_id": comp, "display_name": "ExComp", "is_compliance": True, "groups": []}))
    _ok(w.s.post("/v1/roles", json={"principal_id": comp, "role": "compliance_admin", "scope_id": "*"}))
    ps_ada = _ok(w.s.post("/v1/spaces", json={"kind": "personal", "name": f"PS {w.tag}", "created_by": w.ada}))["space_id"]
    tid = w.task(w.ada, ps_ada)
    appr_id = f"apr_ex_{w.tag}"
    with w.tx() as conn:
        conn.execute(
            """insert into approval (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage)
               values (%s, %s, %s, 'actions.email_send', %s, '{}', 'pending', %s, 0)""",
            (appr_id, tid, w.ada, f"dig_ex_{w.tag}", json.dumps([{"stage": 1, "role": "compliance", "status": "pending"}])),
        )
        ne._on_approval(conn, {"kind": "approval.requested", "ref_id": appr_id})
        row_before = conn.execute(
            "select * from notification where principal_id = %s and source->>'approval_id' = %s",
            (comp, appr_id),
        ).fetchone()
        assert row_before is not None and nd.visible(conn, row_before)
        conn.execute("delete from principal_role where principal_id = %s and role = 'compliance_admin'", (comp,))
        conn.execute("update principal set is_compliance = false where principal_id = %s", (comp,))
        assert not nd.visible(conn, row_before)
    assert not any(appr_id in (n.get("link") or "") for n in w.news(comp))
    assert _ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0

    # 2) Notification with safe_title='' and restricted label_ids is hidden at creation, listing, counting, and delivery (including after losing a label).
    with w.tx() as conn:
        notify(
            conn, [w.ben], kind="approval.waiting", severity="action",
            title=f"Approve action on SECRET_DEAL_{w.tag}", safe_title="",
            space_id=w.room, epoch=1, label_ids=[w.deal], dedupe_key=f"st_bob_{w.tag}",
        )
        row_ben = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s", (w.ben, f"st_bob_{w.tag}")
        ).fetchone()
        assert not (row_ben and nd.visible(conn, row_ben))
        # Even if a row already existed (Ada had the label when created) and the label is later removed:
        notify(
            conn, [w.ada], kind="monitor.alert", severity="alert",
            title=f"Alert SECRET_DEAL_{w.tag}", safe_title="",
            space_id=w.room, epoch=1, label_ids=[w.deal], dedupe_key=f"st_ada_{w.tag}",
        )
    assert any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ada))
    _ok(w.s.post("/v1/entitlements/events", json={"principal_id": w.ada, "group_id": f"deal_{w.tag}", "op": "remove"}))
    with w.tx() as conn:
        row_ada = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s", (w.ada, f"st_ada_{w.tag}")
        ).fetchone()
        assert row_ada is not None and not nd.visible(conn, row_ada)
    assert not any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ada))
    assert not any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ben))


def test_brief_hides_restricted_grid_columns_personal_titles_and_inactive_users(w):
    """Access H5.4, M2, L2: brief._grids enforces grid_column & artifact labels, personal workspace auto-titles never leave the app, and send_briefs skips inactive users."""
    from session_svc.brief import build_brief, outside_brief
    from session_svc.notify import notify
    from session_svc.notify_delivery import outside_message

    # 1) H5.4: brief._grids must not count answered/flagged cells in columns or artifacts the viewer cannot read.
    art_pub = _ok(
        w.s.post(
            f"/v1/spaces/{w.room}/uploads",
            json={
                "uploaded_by": w.ada, "uri": f"file:///tmp/gp_{w.tag}.txt", "name": f"gp_{w.tag}.txt", "kind": "text",
                "size_bytes": 10, "chunks": [{"ord": 0, "page": 1, "text": "Public"}],
            },
        )
    )["artifact_id"]
    grid_id = _ok(
        w.s.post(
            f"/v1/spaces/{w.room}/grids",
            json={
                "created_by": w.ada,
                "title": f"Mixed Grid {w.tag}",
                "questions": [
                    {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
                    {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
                ],
                "artifact_ids": [art_pub],
            },
        )
    )["grid_id"]
    g_ada = _ok(w.s.get(f"/v1/grids/{grid_id}", params={"viewer": w.ada}))
    col_sec = g_ada["columns"][1]["column_id"]
    row_pub = _ok(w.s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": w.ada}))["rows"][0]["row_id"]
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

    # 2) M2: Personal session auto-titled from first prompt never leaks into outside_brief or allow_body=False notifications.
    secret_prompt = f"Acquisition bid for Project Zeus {w.tag}"
    ps_titled = _ok(w.s.post("/v1/spaces", json={"kind": "personal", "name": "New chat", "created_by": w.ada}))["space_id"]
    with w.tx() as conn:
        conn.execute("update space set title_customized = false where space_id = %s", (ps_titled,))
    _ok(w.s.post(f"/v1/spaces/{ps_titled}/messages", json={"author": w.ada, "kind": "chat", "body": {"text": secret_prompt}}))
    art_p = _ok(
        w.s.post(
            f"/v1/spaces/{ps_titled}/uploads",
            json={"uploaded_by": w.ada, "uri": f"file:///tmp/pt_{w.tag}.txt", "name": "p.txt", "kind": "text", "size_bytes": 10, "chunks": [{"ord": 0, "text": "x"}]},
        )
    )["artifact_id"]
    g_p = _ok(
        w.s.post(
            f"/v1/spaces/{ps_titled}/grids",
            json={"created_by": w.ada, "title": "SecretGridTitle", "questions": [{"title": "Q", "question": "Q?", "answer_type": "text"}], "artifact_ids": [art_p]},
        )
    )["grid_id"]
    with w.tx() as conn:
        conn.execute("update grid_cell set state = 'answered' where grid_id = %s", (g_p,))
        conn.execute("update grid set updated_at = now() where grid_id = %s", (g_p,))
        notify(
            conn, [w.ada], kind="monitor.alert", severity="alert",
            title=f"Monitor alert in {secret_prompt}", safe_title=f"Monitor alert in {secret_prompt}",
            space_id=ps_titled, epoch=1, dedupe_key=f"m2_{w.tag}",
        )
        n_row = conn.execute("select * from notification where principal_id = %s and dedupe_key = %s", (w.ada, f"m2_{w.tag}")).fetchone()
        out_msg = outside_message(conn, n_row, allow_body=False)
        br_ada = build_brief(conn, w.ada)
        ob_ada = outside_brief(conn, br_ada, allow_body=False)
    assert "Project Zeus" not in json.dumps(ob_ada)
    assert "SecretGridTitle" not in json.dumps(ob_ada)
    assert "Project Zeus" not in out_msg["title"]
    # Clean up test grids so their queued extraction launches don't leak into later tests in the shared DB.
    _ok(w.s.delete(f"/v1/grids/{grid_id}", params={"actor": w.ada}))
    _ok(w.s.delete(f"/v1/grids/{g_p}", params={"actor": w.ada}))

    # 3) L2: Deactivated users do not get morning briefs generated by send_briefs.
    w.prefs(w.cy, brief_enabled=True, brief_days=[1, 2, 3, 4, 5, 6, 7], time_zone="UTC", brief_channels=["email"], brief_when_empty="short")
    _brief_due(w, w.cy)
    with w.tx() as conn:
        conn.execute("update principal set active = false where principal_id = %s", (w.cy,))
    try:
        w.job("morning-brief")
        with w.tx() as conn:
            assert conn.execute("select 1 from morning_brief where principal_id = %s", (w.cy,)).fetchone() is None
    finally:
        with w.tx() as conn:
            conn.execute("update principal set active = true where principal_id = %s", (w.cy,))


def test_grouped_alerts_never_swallow_second_breach_or_overwrite_first(w, mailbox):
    """Correctness 4: distinct alerts stay readable and reach external channels; non-alert grouping never swallows updates after fan-out."""
    from session_svc import notify as notify_mod
    from session_svc import notify_delivery

    w.prefs(w.ada, channels={"alerts": {"email": True}, "replies": {"email": True}})
    group_key = f"monitor-alert:mon_{w.tag}"
    with w.tx() as conn:
        notify_mod.notify(
            conn, [w.ada], kind="monitor.alert", title="Company A breached leverage",
            safe_title="Monitor alert", body="Company A rose to 5.1x (limit 4.5x)",
            link=f"/monitors/mon_{w.tag}", space_id=w.room, epoch=1, severity="alert",
            dedupe_key=f"alert:{w.tag}:A", group_key=group_key, group_title="{n} alerts on Credit Watchlist",
        )
        assert notify_delivery.fan_out(conn) >= 1
        notify_mod.notify(
            conn, [w.ada], kind="monitor.alert", title="Company B breached headroom",
            safe_title="Monitor alert", body="Company B fell to 6.0% (limit 10%)",
            link=f"/monitors/mon_{w.tag}", space_id=w.room, epoch=1, severity="alert",
            dedupe_key=f"alert:{w.tag}:B", group_key=group_key, group_title="{n} alerts on Credit Watchlist",
        )
        second_fanout = notify_delivery.fan_out(conn)
        deliveries = conn.execute(
            """select d.delivery_id, d.channel, d.status, n.title, n.body
               from notification_delivery d join notification n using (notification_id)
               where n.principal_id = %s and n.kind = 'monitor.alert'""",
            (w.ada,),
        ).fetchall()
    assert second_fanout >= 1 and len(deliveries) >= 2
    bodies = {n["body"] for n in w.news(w.ada) if n["kind"] == "monitor.alert"}
    assert "Company A rose to 5.1x (limit 4.5x)" in bodies and "Company B fell to 6.0% (limit 10%)" in bodies

    # Non-alert grouping folds a burst before fan-out, then starts a new row after fan-out instead of swallowing later news.
    reply_group = f"reply:thr_{w.tag}"
    with w.tx() as conn:
        notify_mod.notify(
            conn, [w.ada], kind="reply", title="First reply", safe_title="First reply", body="One",
            space_id=w.room, epoch=1, dedupe_key=f"r1:{w.tag}", group_key=reply_group, group_title="{n} replies",
        )
        notify_mod.notify(
            conn, [w.ada], kind="reply", title="Second reply", safe_title="Second reply", body="Two",
            space_id=w.room, epoch=1, dedupe_key=f"r2:{w.tag}", group_key=reply_group, group_title="{n} replies",
        )
        assert notify_delivery.fan_out(conn) == 1
        notify_mod.notify(
            conn, [w.ada], kind="reply", title="Third reply", safe_title="Third reply", body="Three",
            space_id=w.room, epoch=1, dedupe_key=f"r3:{w.tag}", group_key=reply_group, group_title="{n} replies",
        )
        assert notify_delivery.fan_out(conn) == 1


def test_outbox_gather_recovers_after_failure_or_crash_checks_siblings_and_keeps_approval_buttons(w, mailbox):
    """Correctness 5: gathered siblings survive transient failures and worker crashes without duplicates, pass all per-notification checks, and never fold approvals."""
    from session_svc import notify as notify_mod
    from session_svc import notify_delivery

    w.prefs(w.ada, channels={"mentions": {"email": True}, "approvals": {"email": True}})

    # 1) Transient failure + worker crash recovery with zero dropped or duplicated deliveries.
    with w.tx() as conn:
        for i in range(4):
            notify_mod.notify(
                conn, [w.ada], kind="mention", title=f"Mention #{i}", safe_title=f"Mention #{i}",
                body=f"Message {i}", link=f"/spaces/{w.room}", space_id=w.room, epoch=1,
                dedupe_key=f"gather:{w.tag}:{i}",
            )
        assert notify_delivery.fan_out(conn) == 4
        conn.execute(
            "update notification_delivery set next_attempt_at = now() - interval '1 second' where principal_id = %s",
            (w.ada,),
        )
        first = [c for c in notify_delivery.claim(conn, ["email"], 10) if c["principal_id"] == w.ada]
        assert len(first) == 1 and "4 new notifications" in first[0]["message"]["title"]

        # Transient failure re-queues lead and all 3 siblings together.
        notify_delivery.record_result(conn, first[0]["delivery_id"], first[0]["attempt"], ok=False, error="503 Temporary Unavailable")
        conn.execute(
            "update notification_delivery set next_attempt_at = now() - interval '1 second' where principal_id = %s and status = 'queued'",
            (w.ada,),
        )
        retried = [c for c in notify_delivery.claim(conn, ["email"], 10) if c["principal_id"] == w.ada]
        assert len(retried) == 1 and "4 new notifications" in retried[0]["message"]["title"]
        statuses = conn.execute(
            "select status from notification_delivery where principal_id = %s and channel = 'email'",
            (w.ada,),
        ).fetchall()
        assert all(r["status"] == "sending" for r in statuses)

        # Simulate worker dying between claiming and sending (lead lease expires).
        conn.execute(
            "update notification_delivery set lease_until = now() - interval '1 second' where delivery_id = %s",
            (retried[0]["delivery_id"],),
        )
        recovered = [c for c in notify_delivery.claim(conn, ["email"], 10) if c["principal_id"] == w.ada]
        assert len(recovered) == 1 and "4 new notifications" in recovered[0]["message"]["title"]
        # Late report from dead worker is ignored and does not disturb the recovered claim.
        assert notify_delivery.record_result(conn, retried[0]["delivery_id"], retried[0]["attempt"], ok=False, error="late") is None
        # Once the recovered send succeeds, siblings are marked skipped ('sent with others') and nothing is sent twice.
        assert notify_delivery.record_result(conn, recovered[0]["delivery_id"], recovered[0]["attempt"], ok=True) == "sent"
        assert [c for c in notify_delivery.claim(conn, ["email"], 10) if c["principal_id"] == w.ada] == []

    # 2) Stale or unwanted siblings are skipped and excluded from gathered summaries; approvals are never folded.
    w.prefs(w.ben, channels={"mentions": {"email": True}, "approvals": {"email": True}, "replies": {"email": True}})
    muted_room = w.make_room(f"Muted {w.tag}", [w.ada, w.ben])
    w.read(w.ben, room=muted_room, muted=True)
    with w.tx() as conn:
        for i in range(4):
            notify_mod.notify(
                conn, [w.ben], kind="mention", title=f"Fresh #{i}", safe_title=f"Fresh #{i}",
                space_id=w.room, epoch=1, dedupe_key=f"fresh:{w.tag}:{i}",
            )
        # 1 stale mention (> 2*STALE_HOURS old) and 1 reply in a muted room (not wanted)
        notify_mod.notify(
            conn, [w.ben], kind="mention", title="Ancient", safe_title="Ancient",
            space_id=w.room, epoch=1, dedupe_key=f"old:{w.tag}",
        )
        notify_mod.notify(
            conn, [w.ben], kind="reply", title="Muted reply", safe_title="Muted reply",
            space_id=muted_room, epoch=1, dedupe_key=f"muted:{w.tag}",
        )
        assert notify_delivery.fan_out(conn) >= 5
        conn.execute(
            "update notification set created_at = now() - interval '100 hours' where principal_id = %s and dedupe_key = %s",
            (w.ben, f"old:{w.tag}"),
        )
        # Queue a muted-room delivery directly as if muted after fan-out.
        muted_nid = conn.execute(
            "select notification_id from notification where principal_id = %s and dedupe_key = %s",
            (w.ben, f"muted:{w.tag}"),
        ).fetchone()["notification_id"]
        conn.execute(
            """insert into notification_delivery (delivery_id, kind, channel, principal_id, notification_id, target)
               values (%s, 'notification', 'email', %s, %s, '') on conflict do nothing""",
            (f"ndl_m_{w.tag}", w.ben, muted_nid),
        )
    # Plus a pending approval waiting for Ben — must NOT be folded into the summary!
    apr_id = _approval(w, w.task(w.ben), key=f"keepbtn-{w.tag}")
    w.settle()
    with w.tx() as conn:
        notify_delivery.fan_out(conn)
        conn.execute(
            "update notification_delivery set next_attempt_at = now() - interval '1 second' where principal_id = %s",
            (w.ben,),
        )
        ben_claimed = [c for c in notify_delivery.claim(conn, ["email"], 20) if c["principal_id"] == w.ben]
    kinds = {c["message"]["kind"]: c["message"] for c in ben_claimed}
    assert "approval.waiting" in kinds and kinds["approval.waiting"]["source"]["approval_id"] == apr_id
    assert "summary" in kinds and kinds["summary"]["title"] == "4 new notifications"
    assert all("Ancient" not in item["title"] and "Muted reply" not in item["title"] for item in kinds["summary"]["items"])
