from __future__ import annotations

import json
import threading
import time

import pytest

from tests.calculators.scenarios.helpers import _simple_doc
from tests.conftest import ok
from tests.platform_tools.making.helpers import COPY, GRID, LAW, POST


def test_a_refusal_names_no_files_that_people_here_may_not_know(m):
    deal = m.make_room("Old files", "ivy", "joe")
    for name in ("Zebra one.pdf", "Zebra two.pdf"):
        m.f.upload(deal, m.id("ivy"), name)
    m.add_member(deal, "kim")
    base = {"title": "T", "questions": [LAW], "room": deal}
    task, private, there = m.run(m.shared), m.run(), m.run(deal)
    assert "can't read 2 of those files" in m.ask(task, GRID, {**base, "files": ["*"]})["reason"]
    some = m.ask(task, GRID, {**base, "files": ["*", "zebra ONE.pdf"]}, "c2")["reason"]
    assert "Zebra one.pdf and 1 more of those files" in some and "two" not in some
    for run in (private, there):
        assert "Zebra one.pdf" in m.ask(run, GRID, {**base, "files": ["*"]})["reason"]
    m.f.sql(
        "update artifact set label_ids = %s where space_id = %s and name = 'Zebra two.pdf'", [m.label], deal
    )
    assert "two" not in m.ask(there, GRID, {**base, "files": ["*"]}, "c2")["reason"], (
        "Joe may not read that one"
    )
    m.done(task, private, there)


def test_only_a_star_stands_for_other_characters(m):
    room = m.make_room("Patterns", "ivy")
    for name in ("Terms [v2].pdf", "Terms v.pdf", "Why?.pdf", "Whys.pdf"):
        file = m.f.upload(room, m.id("ivy"), name)
        m.f.sql("update artifact set name = %s where artifact_id = %s", name, file)
    task, base = m.run(), {"title": "T", "questions": [LAW], "room": room}
    for n, (files, found) in enumerate(
        (
            (["terms [v2]*"], {"Terms [v2].pdf"}),
            (["why?*"], {"Why?.pdf"}),
            (["*.PDF"], {"Terms [v2].pdf", "Terms v.pdf", "Why?.pdf", "Whys.pdf"}),
            (["Why?.pdf", "why?.PDF"], {"Why?.pdf"}),
        )
    ):
        gate = m.ask(task, GRID, {**base, "files": files}, f"p{n}")
        assert gate["status"] == "approval_required", (files, gate)
        listed = m.card(gate["approval_id"])["text"].partition("\nFiles\n")[2]
        assert set(listed.replace("- ", "").split("\n")) == found, files
        m.decide(gate["approval_id"], allow=False)
    out = m.ask(task, GRID, {**base, "files": [f"*{i}*" for i in range(21)]}, "many")
    assert out["status"] == "declined" and "at most 20" in out["reason"]
    m.done(task)


def test_no_line_of_a_card_can_pass_for_another(m):
    room = m.make_room("Lines", "ivy")
    m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task = m.run()
    question = {
        "title": "Law\n2. Fake",
        "question": "Which?\n\nFiles\n- Fake.pdf",
        "answer_type": "choice",
        "options": ["A\nB", "C"],
    }
    out = m.ask(task, GRID, {"title": "Lease\r\nRoom: Fake\u2028x", "questions": [question], "room": room})
    shown = m.card(out["approval_id"])
    assert shown["Title"] == "Lease Room: Fake x"
    lines = shown["text"].split("\n")
    assert lines[1].startswith("1. Law 2. Fake: Which?") and "one of: A B, C" in shown["text"]
    assert lines.count("Files") == 1 and [x for x in lines if x.startswith("- ")] == ["- Lease.pdf"]
    start = m.ask(task, "conclave.start_session", {"title": "One\nWho can see it: all", "brief": "b"}, "s")
    assert m.card(start["approval_id"])["Title"] == "One Who can see it: all"
    calc = m.calculator(m.mine)
    m.f.sql("update artifact set title = %s where artifact_id = %s", "Model\nFrom: Fake", calc)
    assert m.card(m.ask(task, COPY, {"item": calc, "room": room})["approval_id"])["What"].startswith(
        "Model From: Fake ("
    )
    m.done(task)


def test_the_card_says_what_goes_along_with_an_answer(m):
    deal = m.make_room("Along", "ivy", "joe")
    body = {
        "text": "4.4x",
        "sources": [{"title": "a"}, {"title": "b"}],
        "artifacts": ["art_1"],
        "calculations": [{}],
        "calculations_more": 2,
        "thinking": "hm",
    }
    answer = m.say("", room=m.mine, kind="agent", body=body)
    plain = m.say("4.4x", room=m.mine, kind="agent")
    task = m.run()
    shown = m.card(m.ask(task, POST, {"room": deal, "answer": answer})["approval_id"])
    assert (
        shown["Goes along"]
        == "2 sources, 3 calculations, 1 chart or file, the agent's notes on how it worked"
    )
    assert "Goes along" not in m.card(m.ask(task, POST, {"room": deal, "answer": plain}, "c2")["approval_id"])
    assert "Goes along" not in m.card(m.ask(task, POST, {"room": deal, "text": "4.4x"}, "c3")["approval_id"])
    m.done(task)


def test_the_audit_log_says_that_an_agent_did_it(m):
    room = m.make_room("Audited", "ivy")
    m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task = m.run()
    grid = m.confirmed(task, GRID, {"title": "T", "questions": [LAW], "room": room})["link"].rpartition("/")[
        2
    ]
    copy = m.confirmed(task, COPY, {"item": m.calculator(m.mine), "room": room}, "c2")["link"].rpartition(
        "/"
    )[2]
    for made in (grid, copy):
        logged = m.f.sql("select record from audit_event where record_id = %s and op ilike 'insert'", made)
        assert logged and f"{m.id('ivy')} (through an agent)" in json.dumps(logged[0]["record"]), made
    by_hand = m.calculator(room)
    assert "through an agent" not in json.dumps(
        m.f.sql("select record from audit_event where record_id = %s", by_hand), default=str
    )
    m.done(task)


def test_shared_on_by_hand_it_no_longer_says_through_an_agent(m):
    deal = m.make_room("Handed", "ivy", "joe")
    task = m.run()
    post = m.confirmed(task, POST, {"room": deal, "text": "4.4x"})["link"].rpartition("/")[2]
    again = ok(
        m.s.post(f"/v1/messages/{post}/share", json={"target_space_id": m.shared, "shared_by": m.id("joe")})
    )["message_id"]
    bodies = {
        r["message_id"]: r["body"]
        for r in m.f.sql("select message_id, body from message where message_id = any(%s)", [post, again])
    }
    assert bodies[post]["by_agent"] is True and "by_agent" not in bodies[again]
    m.done(task)


def test_cards_that_ran_out_of_time_do_not_count(m):
    deal = m.make_room("Lapsed", "ivy")
    task = m.run()
    for i in range(3):
        m.ask(task, POST, {"room": deal, "text": "x"}, f"c{i}")
    assert m.ask(task, POST, {"room": deal, "text": "x"}, "c3")["status"] == "declined"
    m.f.sql("update approval set expires_at = now() - interval '1 minute' where task_id = %s", task)
    assert m.ask(task, POST, {"room": deal, "text": "x"}, "c3")["status"] == "approval_required"
    m.done(task)


def test_an_item_with_problems_is_refused_before_anybody_is_asked(m):
    deal = m.make_room("Broken", "ivy")
    calc = m.calculator(m.mine)
    diagram = ok(
        m.s.post(f"/v1/spaces/{m.mine}/diagrams", json={"created_by": m.id("ivy"), "title": "D"}), 201
    )["diagram_id"]
    task = m.run()
    for item, broken in (
        (calc, {"title": "Zebra", "inputs": [], "formulas": [{"id": "x", "expr": "leopard +"}]}),
        (diagram, {"elements": "x"}),
    ):
        args = {"item": item, "room": deal}
        m.decide(m.ask(task, COPY, args, item)["approval_id"])
        m.f.sql("update artifact set inline_content = %s where artifact_id = %s", json.dumps(broken), item)
        assert "has problems" in m.make(task, COPY, args, item, status=422)["detail"]
        out = m.ask(task, COPY, args, f"{item}2")
        assert (
            out["status"] == "declined"
            and "has problems" in out["reason"]
            and "leopard" not in out["reason"].lower()
        )
    m.done(task)


def test_one_call_makes_one_thing(m):
    deal = m.make_room("One call", "ivy")
    calc, task = m.calculator(m.mine), m.run()
    post, copy = {"room": deal, "text": "x"}, {"item": calc, "room": deal}
    for tool, args in ((POST, post), (COPY, copy)):
        m.decide(m.ask(task, tool, args)["approval_id"])
    m.make(task, POST, post)
    assert "call_id" in m.make(task, COPY, copy, status=409)["detail"]
    m.done(task)


@pytest.mark.parametrize(
    ("path", "doc"),
    [
        ("scenarios", _simple_doc("AKIAIOSFODNN7EXAMPLE")),
        ("diagrams", {"title": "AKIAIOSFODNN7EXAMPLE", "elements": []}),
    ],
)
def test_making_one_by_hand_scans_it_before_looking_at_access(m, monkeypatch, path, doc):
    from session_svc.calculators.scenarios import copying as scenario_copying
    from session_svc.calculators.scenarios.routes import versions as scenario_versions
    from session_svc.diagrams import copying as diagram_copying
    from session_svc.diagrams.routes import live_ops
    from session_svc.diagrams.routes import versions as diagram_versions

    for module in (scenario_copying, scenario_versions, diagram_copying, live_ops, diagram_versions):
        monkeypatch.setattr(module, "_division_upload_labels", lambda _conn, _space: [m.label])
    body = {"created_by": m.id("joe"), "document": doc}
    assert m.s.post(f"/v1/spaces/{m.shared}/{path}", json=body).status_code == 400
    body["document"] = {**doc, "title": "Fine"}
    assert m.s.post(f"/v1/spaces/{m.shared}/{path}", json=body).status_code == 403


def test_somebody_joining_just_then_is_waited_for_and_noticed(m):
    room = m.make_room("Race", "ivy")
    task, args = m.run(), {"room": room, "text": "Leopard"}
    m.decide(m.ask(task, POST, args)["approval_id"])
    out = {}
    with m.tx() as conn:
        conn.execute("select 1 from space where space_id = %s for update", (room,))
        conn.execute(
            "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 2)",
            (room, m.id("kim")),
        )
        posting = threading.Thread(target=lambda: out.update(m.make(task, POST, args, status=409)))
        posting.start()
        time.sleep(0.5)
        assert posting.is_alive()
    posting.join(20)
    assert "somebody joined" in out["detail"]
    m.done(task)
