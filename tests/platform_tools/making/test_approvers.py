from __future__ import annotations

import json

from tests.conftest import ok
from tests.platform_tools.making.helpers import COPY, GRID, LAW, POST


def test_a_member_may_approve_a_grid_here_that_they_may_read(m):
    room = m.make_room("Peers", "ivy", "joe")
    m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task, args = m.run(room), {"title": "Lease terms", "questions": [LAW]}
    with m.rule(GRID, {"role": "peer"}, room=room):
        aid = m.ask(task, GRID, args)["approval_id"]
        m.decide(aid)
        assert m.told(aid) == {m.id("joe")} and m.read(aid, "joe").status_code == 200
        labels = "update approval set summary = jsonb_set(summary, '{content_labels}', %s::jsonb) where approval_id = %s"
        m.f.sql(labels, json.dumps([m.label]), aid)
        assert m.told(aid) == set() and m.read(aid, "joe").status_code == 403
        m.decide(aid, "joe", status=403)
        m.f.sql(labels, "[]", aid)
        assert m.decide(aid, "joe")["status"] == "approved"
        m.make(task, GRID, args)
    m.done(task)


def test_a_step_that_nobody_else_can_take_is_refused_at_once(m):
    room = m.make_room("Only Ivy", "ivy")
    m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task, args = m.run(room), {"title": "Lease terms", "questions": [LAW]}
    for role in ("peer", "space_member"):
        with m.rule(GRID, {"role": role}, room=room):
            out = m.ask(task, GRID, args, role)
            assert (
                out["status"] == "declined"
                and "another member of the room" in out["reason"]
                and "Nothing was done" in out["reason"]
            )
    assert m.f.sql("select 1 from approval where task_id = %s", task) == []
    with m.rule("conclave.start_session", {"role": "peer"}, room=room):
        assert (
            m.ask(task, "conclave.start_session", {"title": "T", "brief": "b"}, "s")["status"] == "declined"
        )
    m.done(task)


def test_a_barrier_to_any_room_involved_keeps_an_approver_out(m):
    source, target = m.make_room("Barrier source", "ivy", "kim"), m.make_room("Barrier target", "ivy", "kim")
    calc, answer = m.calculator(source), m.say("Zebra closes on Friday", room=source, kind="agent")
    task = m.run()
    asks = ((COPY, {"item": calc, "room": target}), (POST, {"room": target, "answer": answer}))
    with m.rule("conclave.*", m.give("lee")):
        for tool, args in asks:
            for n, walled in enumerate((source, target)):
                wall = "update space set barriers = %s where space_id = %s"
                m.f.sql(wall, ["private"], walled)
                assert "holds that role" in m.ask(task, tool, args, f"no{n}")["reason"], (tool, walled)
                m.f.sql(wall, [], walled)
                aid = m.ask(task, tool, args, f"yes{n}")["approval_id"]
                m.decide(aid)
                assert m.read(aid, "lee").status_code == 200 and m.told(aid) == {m.id("lee")}
                m.f.sql(wall, ["private"], walled)
                assert m.read(aid, "lee").status_code == 403 and m.told(aid) == set()
                m.decide(aid, "lee", status=403)
                m.f.sql(wall, [], walled)
                m.decide(aid, "lee", allow=False)
    m.done(task)


def test_oversight_of_a_division_ends_at_what_is_about_another_room(m, senior_room):
    room, *_ = senior_room
    private = m.make_room("Private deal", "ivy", "kim")
    task = m.run(room)
    away = m.ask(task, "conclave.start_session", {"title": "Zebra", "brief": "Leopard"}, "s")["approval_id"]
    m.f.upload(room, m.id("ivy"), "Lease.pdf")
    here = m.ask(task, GRID, {"title": "Lease terms", "questions": [LAW]})["approval_id"]
    assert m.read(here, "eve").status_code == 200, "Compliance oversees the division room itself"
    assert m.read(away, "eve").status_code == 403
    run = ok(m.s.get(f"/v1/tasks/{task}/details", params={"viewer": m.id("kim")}))
    assert "leopard" not in json.dumps(run, default=str).lower()
    calc = m.calculator(private)
    div = m.f.sql("select division_id from space where space_id = %s", room)[0]["division_id"]
    m.f.role(m.id("lee"), "division_admin", div)
    for who, step in (
        ("eve", {"role": "compliance"}),
        ("lee", {"role": "division_admin", "division_id": div}),
    ):
        with m.rule(COPY, step):
            args = {"item": calc, "room": room}
            aid = m.ask(task, COPY, args, who)["approval_id"]
            m.decide(aid)
            assert m.read(aid, who).status_code == 200 and m.id(who) in m.told(aid)
            labels = "update approval set summary = jsonb_set(summary, '{content_labels}', %s::jsonb) where approval_id = %s"
            wall = "update space set barriers = %s where space_id = %s"
            for change, there, back, where in (
                (labels, f"[{m.label}]", "[]", aid),
                (wall, ["private"], [], private),
            ):
                m.f.sql(change, there, where)
                assert (
                    m.read(aid, who).status_code == 403
                    and m.id(who) not in m.told(aid)
                    and aid not in m.inbox(who)
                ), (who, change)
                m.decide(aid, who, status=403)
                m.f.sql(change, back, where)
            m.decide(aid, who, allow=False)
    m.done(task)


def test_what_is_off_in_the_room_it_is_for_or_comes_from_is_refused(m):
    source, target = m.make_room("Switch source", "ivy", "joe"), m.make_room("Switch target", "ivy", "joe")
    calc = m.calculator(source)
    diagram = ok(
        m.s.post(f"/v1/spaces/{source}/diagrams", json={"created_by": m.id("ivy"), "title": "Structure"}), 201
    )["diagram_id"]
    m.f.upload(target, m.id("ivy"), "Lease.pdf")
    task = m.run()
    copy_calc, copy_diagram = {"item": calc, "room": target}, {"item": diagram, "room": target}
    grid, post = {"title": "T", "questions": [LAW], "room": target}, {"room": target, "text": "x"}
    for n, (feature, room, tool, args) in enumerate(
        (
            ("calculators", source, COPY, copy_calc),
            ("calculators", target, COPY, copy_calc),
            ("diagrams", source, COPY, copy_diagram),
            ("diagrams", target, COPY, copy_diagram),
            ("platform_tools", target, COPY, copy_calc),
            ("platform_tools", target, GRID, grid),
            ("platform_tools", target, POST, post),
            ("data_rooms", target, GRID, grid),
        )
    ):
        with m.off(feature, room):
            out = m.ask(task, tool, args, f"off{n}")
            assert out["status"] == "declined" and (
                "turned off" in out["reason"] or "disabled" in out["reason"]
            ), (feature, room, out)
    m.decide(m.ask(task, COPY, copy_diagram)["approval_id"])
    with m.off("diagrams", target):
        m.make(task, COPY, copy_diagram, status=403)
        made = m.s.post(f"/v1/spaces/{target}/diagrams", json={"created_by": m.id("ivy"), "title": "By hand"})
        assert made.status_code == 403
    m.make(task, COPY, copy_diagram)
    m.done(task)
