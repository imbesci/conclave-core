from __future__ import annotations

from tests.conftest import ok
from tests.documents.reviews.helpers import _add_member, _addr, _room


def test_threads_follow_the_message_they_hang_from(apps, world):
    s, f = apps["session"], world["f"]
    room = _room(s, world, "ada", "bo")
    url = f"/v1/spaces/{room}/messages"
    root = f.message(room, world["ada"], "Old topic")["message_id"]
    reply = f.message(room, world["bo"], "Reply", thread_root_id=root)["message_id"]
    assert (
        s.post(url, json={"author": world["ada"], "body": {"text": "x"}, "thread_root_id": reply}).status_code
        == 404
    )
    m = next(x for x in s.get(url, params={"viewer": world["ada"]}).json() if x["message_id"] == root)
    assert (m["reply_count"], m["last_reply_by"], m["reply_authors"]) == (
        1,
        world["bo"],
        [world["bo"]],
    ) and m["last_reply_at"]

    _add_member(s, room, world["cy"], world["ada"])
    f.message(room, world["bo"], f"@{world['cy']} secret", thread_root_id=root)
    cy = world["cy"]
    assert s.get(url, params={"viewer": cy, "thread_root_id": root}).status_code == 404
    assert s.post(url, json={"author": cy, "body": {"text": "hi"}, "thread_root_id": root}).status_code == 404
    assert (
        s.post(f"/v1/spaces/{room}/typing", json={"principal_id": cy, "thread_root_id": root}).status_code
        == 404
    )
    assert (
        s.post(
            "/v1/tasks",
            json={"space_id": room, "requested_by": cy, "agent_role": "lead", "thread_root_id": root},
        ).status_code
        == 404
    )
    assert not f.sql("select 1 from notification where principal_id = %s and space_id = %s", cy, room)
    assert len(s.get(url, params={"viewer": world["ada"], "thread_root_id": root}).json()) == 2


def test_typing_in_a_thread_names_the_thread(apps, world):
    from session_svc.live.hub.live_hub import hub

    s, f = apps["session"], world["f"]
    room = _room(s, world, "ada", "bo")
    root = f.message(room, world["ada"], "Topic")["message_id"]
    ok(s.post(f"/v1/spaces/{room}/typing", json={"principal_id": world["bo"], "thread_root_id": root}))
    assert hub.active_typing(room)[0]["thread_root_id"] == root
    ok(s.post(f"/v1/spaces/{room}/typing", json={"principal_id": world["bo"]}))
    assert "thread_root_id" not in hub.active_typing(room)[0]


def test_who_a_message_is_for_is_decided_here(apps, world):
    s, f = apps["session"], world["f"]
    room = _room(s, world, "ada", "bo")
    to = lambda text, space=room, who="ada", **kw: _addr(s, space, world[who], text, **kw)

    assert to("Lunch?").json() == {"to": "people", "role": None, "mentions": []}
    assert to(f"@Bo {world['tag']} can you check?").json()["mentions"] == [world["bo"]]
    assert to("@agent summarise this").json()["to"] == "agent"
    assert to("Could the @analyst rerun it?").json() == {"to": "agent", "role": "analyst", "mentions": []}
    for text in (
        "write to me@agent.com",
        "run `@agent` later",
        "@agents-list",
        "the @agentic tool",
        "agent, please",
    ):
        assert to(text).json()["to"] == "people", text
    assert to("Rerun it", to="agent", role="analyst").json()["role"] == "analyst"
    assert to("hello", space=f"personal_{world['ada']}").json()["to"] == "agent"
    assert (
        to("hello", who="dee").status_code == 404
        and to("hello", to="agent", role="extractor").status_code == 400
    )

    url = f"/v1/spaces/{room}/messages"
    mid = s.post(
        url,
        json={
            "author": world["ada"],
            "body": {"text": f"@{world['bo']} see above", "mentions": [world["cy"]]},
        },
    ).json()["message_id"]
    m = s.get(f"{url}/{mid}", params={"viewer": world["bo"]}).json()
    assert m["body"]["mentions"] == [world["bo"]] and m["task_id"] is None
    assert s.get(f"/v1/spaces/{room}/tasks", params={"viewer": world["ada"]}).json() == []
    t = f.task(room, world["ada"])["task_id"]
    (turn,) = [x for x in s.get(f"/v1/tasks/{t}/history").json()["turns"] if x["message_id"] == mid]
    assert turn["to_people"] is True
