from __future__ import annotations

import json

from tests.conftest import ok
from tests.platform_tools.making.helpers import COPY, GRID, LAW, POST


def test_the_exact_text_is_posted_as_shared_by_the_person(m):
    deal = m.make_room("Post deal", "ivy", "joe")
    task, args = m.run(), {"room": deal, "text": "Leverage is **4.4x**.\n\nSee the model."}
    gate = m.ask(task, POST, args)
    shown = m.card(gate["approval_id"])
    assert shown["text"] == args["text"] and shown["Shown as"] == "Shared by you from your workspace"
    m.decide(gate["approval_id"])
    m.make(task, POST, {**args, "text": "Leverage is **5.4x**."}, status=403)
    out = m.make(task, POST, args)
    assert m.make(task, POST, args) == out
    posts = [
        x
        for x in ok(m.s.get(f"/v1/spaces/{deal}/messages", params={"viewer": m.id("joe")}))
        if x["kind"] == "agent"
    ]
    assert (
        len(posts) == 1
        and posts[0]["body"]["text"] == args["text"]
        and posts[0]["body"]["shared_by"] == m.id("ivy")
    )
    assert out["link"] == f"/spaces/{deal}/messages/{posts[0]['message_id']}" and "title" not in out
    done = ok(
        m.s.post(
            f"/v1/tasks/{task}/deliver", json={"author": f"agent:{m.maker}", "body": {"text": "Posted."}}
        )
    )
    assert done["space_id"] == m.mine and done["message_id"] != posts[0]["message_id"]
    ok(
        m.s.post(
            f"/v1/messages/{posts[0]['message_id']}/share",
            json={"target_space_id": m.shared, "shared_by": m.id("joe")},
        )
    )


def test_an_earlier_answer_goes_as_it_stands(m):
    room, deal = m.make_room("Asked", "ivy", "joe"), m.make_room("Told", "ivy", "kim")
    m.say("First answer", room=room, kind="agent")
    last = m.say("Zebra closes on Friday", room=room, kind="agent")
    m.say("Thanks", room=room)
    task = m.run(room)
    gate = m.ask(task, POST, {"room": deal})
    assert m.card(gate["approval_id"])["text"] == "Zebra closes on Friday"
    m.say("A newer one", room=room, kind="agent")
    m.decide(gate["approval_id"])
    out = m.make(task, POST, {"room": deal})
    assert "title" not in out and "Told" not in json.dumps(out) and "[your post](link)" in out["note"]
    [post] = [
        x
        for x in ok(m.s.get(f"/v1/spaces/{deal}/messages", params={"viewer": m.id("kim")}))
        if x["kind"] == "agent"
    ]
    assert post["body"]["text"] == "Zebra closes on Friday" and post["body"]["shared_from_message_id"] == last
    m.f.sql("update message set label_ids = %s where message_id = %s", [m.label], last)
    out = m.ask(task, POST, {"room": m.shared, "answer": f"/spaces/{room}/messages/{last}"}, "c2")
    assert out["status"] == "declined" and "Not everyone" in out["reason"]
    for args in (
        {"room": deal, "text": "a", "answer": last},
        {"room": room, "text": "a"},
        {"room": deal, "answer": "msg_none"},
    ):
        assert m.ask(task, POST, args, "c3")["status"] == "declined"
    m.done(task)


def test_what_the_run_has_read_and_what_must_be_checked_first_stop_a_post(m):
    deal = m.make_room("Strict", "ivy", "joe")
    task, args = m.run(), {"room": deal, "text": "Leverage is 4.4x"}
    aid = m.ask(task, POST, args)["approval_id"]
    m.decide(aid)
    m.read_run(task)
    assert "not everyone" in m.make(task, POST, args, status=403)["detail"]
    m.done(task)
    task = m.run()
    m.f.sql(
        "update space set verification_mode = 'required', verification_changed_by = %s where space_id = %s",
        m.id("ivy"),
        deal,
    )
    with m.tx() as conn:
        from session_svc.verification.checks.settings import room_modes

        assert room_modes(conn, deal)["effective"] == "required"
    out = m.ask(task, POST, args)
    assert out["status"] == "declined" and "have to be checked" in out["reason"]
    m.done(task)


def test_others_here_learn_nothing_and_limits_and_switches_hold(m):
    deal = m.make_room("Zebra", "ivy", "kim")
    task = m.run(m.shared)
    gates = [m.ask(task, POST, {"room": deal, "text": f"Leopard {i}"}, f"c{i}") for i in range(4)]
    assert [g["status"] for g in gates] == ["approval_required"] * 3 + ["declined"]
    aid = gates[0]["approval_id"]
    assert next(c for c in m.cards(m.shared, "joe") if c["approval_id"] == aid) == {
        "approval_id": aid,
        "scoped": True,
        "waiting_for": f"Ivy Marsh {m.tag}",
    }
    run = json.dumps(
        ok(m.s.get(f"/v1/tasks/{task}/details", params={"viewer": m.id("joe")})), default=str
    ).lower()
    assert "zebra" not in run and "leopard" not in run
    child = ok(m.s.post("/v1/tasks", json={"parent_task_id": task, "agent_role": m.maker}))["task_id"]
    for tool, args in (
        (POST, {"room": deal, "text": "x"}),
        (COPY, {"item": "art_1", "room": deal}),
        (GRID, {"title": "t", "questions": [LAW]}),
    ):
        assert m.ask(child, tool, args)["status"] == "blocked"
        m.make(child, tool, args, status=403)
        key = "platform_tools"
        m.f.sql("update feature_flag set default_enabled = false where feature_key = %s", key)
        try:
            with m.tx() as conn:
                from session_svc.features.evaluation import ensure_feature_catalog

                ensure_feature_catalog(conn)
            m.f.sql("update feature_flag set default_enabled = false where feature_key = %s", key)
            assert m.ask(task, tool, args, "off")["status"] == "blocked"
        finally:
            m.f.sql("update feature_flag set default_enabled = true where feature_key = %s", key)
    m.done(task)
