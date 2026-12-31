from __future__ import annotations

from tests.conftest import ok
from tests.documents.reviews.helpers import _add_member, _addr, _room, _stored


def test_address_warns_sender_before_sending_message_with_prejoin_file_without_leaking(apps, world):
    """Leftover #17: /address warns the sender which late joiners won't see a message attaching a pre-join file,
    while hiding everything from the late joiner and outsiders."""
    s = apps["session"]
    room = _room(s, world, "ada", "bo")
    old_file = _stored(s, room, world["ada"], "Prejoin Terms.pdf", "pdf")["artifact_id"]

    b0 = ok(_addr(s, room, world["ada"], "Please review", to="people", artifact_ids=[old_file]), 200)
    assert b0["hidden_from"] == [] and b0["attachment_notice"] == ""

    _add_member(s, room, world["cy"], world["ada"])
    b1 = ok(_addr(s, room, world["ada"], "", to="people", artifact_ids=[old_file]), 200)
    assert [p["principal_id"] for p in b1["hidden_from"]] == [world["cy"]]
    assert (
        b1["attachment_notice"]
        == f"Cy {world['tag']} won't see this message, because the file is from before they joined."
    )
    assert (
        "can't open"
        in ok(_addr(s, room, world["ada"], "Summarize this", to="agent", artifact_ids=[old_file]), 200)[
            "attachment_notice"
        ]
    )

    _add_member(s, room, world["dee"], world["ada"])
    b2 = ok(_addr(s, room, world["ada"], "FYI", to="people", artifact_ids=[old_file]), 200)
    assert {p["principal_id"] for p in b2["hidden_from"]} == {
        world["cy"],
        world["dee"],
    } and "won't see this message" in b2["attachment_notice"]

    new_file = _stored(s, room, world["ada"], "Current Terms.pdf", "pdf")["artifact_id"]
    bn = ok(_addr(s, room, world["ada"], "FYI", to="people", artifact_ids=[new_file]), 200)
    assert bn["hidden_from"] == [] and bn["attachment_notice"] == ""
    assert _addr(s, room, world["cy"], "probe", to="people", artifact_ids=[old_file]).status_code == 404

    sent = ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={
                "author": world["ada"],
                "kind": "chat",
                "body": {"text": "Quiet check"},
                "artifact_ids": [old_file],
            },
        ),
        200,
    )
    assert sent["epoch"] == 1
    mid = sent["message_id"]
    assert any(
        m["message_id"] == mid
        for m in s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["bo"]}).json()
    )
    for who in (world["cy"], world["dee"]):
        assert all(
            m["message_id"] != mid
            for m in s.get(f"/v1/spaces/{room}/messages", params={"viewer": who}).json()
        )


def test_address_warns_when_replying_in_pre_join_thread_in_private_room(apps, cf):
    """In a private room where a newcomer joined at epoch 2, replying in a thread rooted on an epoch-1 message
    won't reach the newcomer (even if they are @mentioned), so POST /address returns hidden_from and a clear
    notice for both people and agent modes, while keeping asking the agent possible."""
    s = apps["session"]
    for pid, name in [("rc_ana2", "Ana Reyes"), ("rc_ben2", "Ben Okafor"), ("rc_chloe2", "Chloe Park")]:
        cf.principal(pid, name, barrier="public", raw=True)
    sid = cf.space("rc_ana2", ["rc_ben2"], name="Pre-Join Thread Room")
    m1_id = cf.message(sid, "rc_ana2", "Epoch 1 discussion on 4.1x leverage")["message_id"]
    _add_member(s, sid, "rc_chloe2", "rc_ana2")

    addr_people = _addr(
        s, sid, "rc_ana2", "Hey @rc_chloe2 can you review?", to="people", thread_root_id=m1_id
    ).json()
    assert "rc_chloe2" in [p["principal_id"] for p in addr_people.get("hidden_from") or []]
    assert addr_people["mentions"] == ["rc_chloe2"]
    assert (
        addr_people["attachment_notice"]
        == "Chloe Park won't see this reply, because this thread started before they joined."
    )

    addr_agent = _addr(s, sid, "rc_ana2", "Summarize this thread", to="agent", thread_root_id=m1_id).json()
    assert "rc_chloe2" in [p["principal_id"] for p in addr_agent.get("hidden_from") or []]
    assert addr_agent["attachment_notice"] == (
        "The agent can't read the start of this thread, because it's from before Chloe Park joined. "
        "Include what it needs in your question."
    )


def test_pre_join_thread_notices_formatting_leaving_and_agent_history(apps, cf):
    """Pre-join thread notices format multiple names naturally, update when members join or leave,
    never leak to newcomers, and tell the agent (without names or topics) that earlier thread messages are hidden."""
    s = apps["session"]
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}
    ok(s.post("/v1/agent-definitions", json={"role": "lead", "version": 6, "tools": ["store1.*"]}))
    for pid, name in [
        ("pj_ana", "Ana"),
        ("pj_old", "Oscar"),
        ("pj_ben", "Ben"),
        ("pj_chloe", "Chloe"),
        ("pj_dana", "Dana"),
        ("pj_eli", "Eli"),
    ]:
        cf.principal(pid, name, barrier="public", raw=True)

    sid = cf.space("pj_ana", ["pj_old"], name="Pre-Join Multi Room")
    root1 = cf.message(sid, "pj_ana", "Confidential Project Zephyr leverage is 4.1x.")["message_id"]
    ask = lambda text, to="people", who="pj_ana": _addr(s, sid, who, text, to=to, thread_root_id=root1)

    r0 = ask("Follow up").json()
    assert r0["hidden_from"] == [] and r0["attachment_notice"] == ""

    _add_member(s, sid, "pj_chloe", "pj_ana")
    assert (
        ask("Hi").json()["attachment_notice"]
        == "Chloe won't see this reply, because this thread started before they joined."
    )
    r1_a = ask("@agent help").json()
    assert r1_a["to"] == "agent" and r1_a["attachment_notice"] == (
        "The agent can't read the start of this thread, because it's from before Chloe joined. Include what it needs in your question."
    )
    assert ask("probe", who="pj_chloe").status_code == 404

    t_pre = cf.task(sid, "pj_ana", thread_root_id=root1)["task_id"]
    h_pre = s.get(f"/v1/tasks/{t_pre}/history", headers=agents_hdrs)
    assert (
        h_pre.status_code == 200
        and h_pre.json()["turns"] == []
        and h_pre.json().get("earlier_messages_hidden") is True
    )
    assert all(tok not in h_pre.text for tok in ("Chloe", "pj_chloe", "Zephyr"))

    root2 = cf.message(sid, "pj_chloe", "New epoch-2 topic")["message_id"]
    for t_id in (
        cf.task(sid, "pj_chloe")["task_id"],
        cf.task(sid, "pj_chloe", thread_root_id=root2)["task_id"],
    ):
        assert (
            not s.get(f"/v1/tasks/{t_id}/history", headers=agents_hdrs).json().get("earlier_messages_hidden")
        )

    _add_member(s, sid, "pj_ben", "pj_ana")
    assert (
        ask("Hi").json()["attachment_notice"]
        == "Ben and Chloe won't see this reply, because this thread started before they joined."
    )
    _add_member(s, sid, "pj_dana", "pj_ana")
    _add_member(s, sid, "pj_eli", "pj_ana")
    assert (
        ask("Hi").json()["attachment_notice"]
        == "Ben, Chloe and 2 others won't see this reply, because this thread started before they joined."
    )
    assert ask("Hi", to="agent").json()["attachment_notice"] == (
        "The agent can't read the start of this thread, because it's from before Ben, Chloe and 2 others joined. Include what it needs in your question."
    )

    for pid in ("pj_ben", "pj_chloe", "pj_dana", "pj_eli"):
        ok(s.delete(f"/v1/spaces/{sid}/members/{pid}"))
    r_left_p, r_left_a = ask("Hi").json(), ask("Hi", to="agent").json()
    assert r_left_p["hidden_from"] == [] and r_left_p["attachment_notice"] == ""
    assert (
        r_left_a["hidden_from"] == []
        and "The agent can't read the start of this thread" in r_left_a["attachment_notice"]
    )
    assert all(name not in r_left_a["attachment_notice"] for name in ("Ben", "Chloe", "Dana", "Eli"))
