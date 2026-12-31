from __future__ import annotations

import json
import uuid

from tests.conftest import ok
from tests.platform_tools.making.helpers import COPY, POST


def test_a_divisions_rule_also_holds_for_what_is_put_there_from_elsewhere(m, senior_room):
    room, role, name, rule = senior_room
    task, args = m.run(), {"room": room, "text": "Leopard terms"}
    out = m.ask(task, POST, args)
    assert [s["role"] for s in out["stages"]] == ["requester", "access_role"], "asked in a private session"
    m.decide(out["approval_id"])
    m.make(task, POST, args, status=403)
    assert m.card(out["approval_id"], "kim")["text"] == "Leopard terms"
    assert m.decide(out["approval_id"], "kim")["status"] == "approved"
    m.make(task, POST, args)
    m.f.sql("delete from principal_role where role = %s", role)
    out = m.ask(task, POST, args, "c2")
    assert out["status"] == "declined" and name in out["reason"]
    m.f.sql("""update approval_policy set stages = '[{"role": "peer"}]' where policy_id = %s""", rule)
    out = m.ask(task, POST, args, "c3")
    assert out["status"] == "declined" and "another of its members" in out["reason"]
    m.done(task)


def test_the_rules_of_the_room_it_comes_from_hold_too(m):
    """Whether it is a copy, an earlier answer, or a text by a run that read something there."""
    head, target = m.give("kim"), m.make_room("Goal", "ivy", "kim")
    source = m.make_room("Origin", "ivy", "kim")
    calc = m.calculator(source)
    answer = f"msg_{uuid.uuid4().hex}"
    m.f.sql(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, 1, 'agent:lead', 'agent', %s)",
        answer,
        source,
        json.dumps({"text": "Falcon is at 4.4x"}),
    )
    reader = m.run()
    seen = {
        "server": "history",
        "items": [{"object_ref": "x", "evidence": {"title": "Falcon", "from_space": source}}],
    }
    ok(m.s.post(f"/v1/tasks/{reader}/reads", json=seen))
    asks = [
        (m.run(), COPY, {"item": calc, "room": target}),
        (m.run(source), POST, {"room": target, "answer": answer}),
        (reader, POST, {"room": target, "text": "Falcon is at 4.4x"}),
    ]
    for task, tool, args in asks:
        assert [s["role"] for s in m.ask(task, tool, args)["stages"]] == ["requester"]
        with m.rule(tool, head, room=source):
            out = m.ask(task, tool, args, "c2")
            assert [s["role"] for s in out["stages"]] == ["requester", "access_role"], tool
            m.decide(out["approval_id"])
            m.make(task, tool, args, "c2", status=403)
            assert m.decide(out["approval_id"], "kim")["status"] == "approved"
            m.make(task, tool, args, "c2")
        with m.rule(tool, {"role": "peer"}, room=source):
            out = m.ask(task, tool, args, "c3")
            assert out["status"] == "declined" and "another of its members" in out["reason"], tool
        m.done(task)


def test_a_rooms_rules_go_with_what_came_from_it_through_later_runs(m):
    """An answer, a later question about it, a calculator made from it, and an answer shared in from there."""
    head, target = m.give("kim"), m.make_room("Goal", "ivy", "kim")
    source, other = m.make_room("Origin", "ivy", "kim"), m.make_room("No part in it", "ivy", "kim")

    def asks(task: str, tool: str, args: dict, call: str) -> list[str]:
        with m.rule(tool, head, room=source):
            out = [s["role"] for s in m.ask(task, tool, args, call)["stages"]]
        with m.rule(tool, head, room=other):
            assert [s["role"] for s in m.ask(task, tool, args, f"{call}-o")["stages"]] == ["requester"], call
        return out

    both = ["requester", "access_role"]
    here = m.f.space(m.id("ivy"), name="Private session", kind="personal")
    first = m.run(here)
    seen = {
        "server": "conclave",
        "items": [{"object_ref": "x", "evidence": {"title": "Falcon", "from_space": source}}],
    }
    ok(m.s.post(f"/v1/tasks/{first}/reads", json=seen))
    calc = m.calculator(here)
    m.f.sql("update artifact set task_id = %s where artifact_id = %s", first, calc)
    answer = ok(m.s.post(f"/v1/tasks/{first}/deliver", json={"body": {"text": "Falcon is at 4.4x"}}))[
        "message_id"
    ]
    m.done(first)
    for turn in ("second", "third"):
        task = m.run(here)
        turns = ok(m.s.get(f"/v1/tasks/{task}/history"))["turns"]
        assert any("4.4x" in t["text"] for t in turns), turn
        assert asks(task, POST, {"room": target, "text": "Falcon is at 4.4x"}, f"{turn}-text") == both
        last = ok(m.s.post(f"/v1/tasks/{task}/deliver", json={"body": {"text": "It is still 4.4x"}}))[
            "message_id"
        ]
        m.f.sql("delete from message where message_id = %s", answer)
        m.done(task)
        answer = last
    for tool, args in (
        (POST, {"room": target}),
        (POST, {"room": target, "answer": answer}),
        (COPY, {"item": calc, "room": target}),
    ):
        task = m.run(here)
        assert asks(task, tool, args, "c") == both, args
        m.done(task)
    shared = f"msg_{uuid.uuid4().hex}"
    m.f.sql(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, 1, 'agent:lead', 'agent', %s)",
        shared,
        here,
        json.dumps({"text": "Shared in", "shared_from_space_id": source}),
    )
    task = m.run()
    assert asks(task, POST, {"room": target, "answer": shared}, "shared") == both
    m.done(task)


def test_somebody_senior_has_to_be_allowed_to_read_what_is_moved(m):
    """The run hasn't read the calculator, so its labels have to count by themselves."""
    tag = uuid.uuid4().hex[:6]
    m.f.sql("insert into access_role (role_id, name) values (%s, %s)", f"r{tag}", f"Head {tag}")
    m.f.sql(
        "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, '*', 'system')",
        m.id("lee"),
        f"r{tag}",
    )
    room, target = m.make_room("From", "ivy", "kim"), m.make_room("To", "ivy", "kim")
    calc = m.calculator(room)
    m.f.sql("update artifact set label_ids = %s where artifact_id = %s", [m.label], calc)
    rule = ok(
        m.s.post(
            "/v1/approval-policies",
            json={
                "actor": "system",
                "name": f"Copies {tag}",
                "owner_tier": "platform",
                "tool_pattern": COPY,
                "stages": [{"role": "access_role", "role_id": f"r{tag}"}],
            },
        )
    )
    try:
        task, args = m.run(room), {"item": calc, "room": target}
        out = m.ask(task, COPY, args)
        assert out["status"] == "declined" and f"Head {tag}" in out["reason"]
        m.f.sql(
            "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, '*', 'system')",
            m.id("kim"),
            f"r{tag}",
        )
        aid = m.ask(task, COPY, args)["approval_id"]
        m.decide(aid)
        m.decide(aid, "lee", status=403)
        assert m.decide(aid, "kim")["status"] == "approved"
        m.make(task, COPY, args)
        m.done(task)
    finally:
        m.f.sql("delete from approval_policy where policy_id = %s", rule["policy_id"])


def test_members_of_the_room_it_was_asked_in_never_approve_what_is_elsewhere(m):
    deal = m.make_room("Elsewhere", "ivy", "kim")
    task, args = m.run(m.shared), {"room": deal, "text": "Leopard terms"}
    for role in ("peer", "space_member"):
        with m.rule(POST, {"role": role}, room=m.shared):
            out = m.ask(task, POST, args, role)
            assert out["status"] == "declined" and "isn't about this room" in out["reason"], role
    aid = m.ask(task, POST, args)["approval_id"]
    m.decide_as_if_first_step_done(aid, "peer")
    assert m.told(aid) == set() and aid not in m.inbox("joe")
    assert m.read(aid, "joe").status_code == 403
    m.decide(aid, "joe", status=403)
    m.done(task)
