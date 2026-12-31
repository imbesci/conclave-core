from __future__ import annotations

import uuid

from tests.conftest import ok
from tests.notifications.delivery.helpers import _approval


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
