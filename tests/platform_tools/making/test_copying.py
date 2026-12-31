from __future__ import annotations

import json

from tests.calculators.scenarios.helpers import _simple_doc
from tests.conftest import ok
from tests.platform_tools.making.helpers import COPY


def test_a_calculator_goes_to_the_room_on_the_card_and_only_once(m):
    calc, deal = m.calculator(m.mine), m.make_room("Copy deal", "joe", "ivy")
    task, args = m.run(), {"item": f"/scenarios/{calc}", "room": f"copy DEAL {m.tag}"}
    gate = m.ask(task, COPY, args)
    shown = m.card(gate["approval_id"])
    assert shown["Room"] == f"Copy deal {m.tag}" and shown["Who can see it"] == f"You, Joe Quill {m.tag}"
    assert (
        shown["What"] == "Falcon model (calculator, version 1)"
        and shown["link"]["href"] == f"/scenarios/{calc}"
    )
    m.make(task, COPY, args, status=403)
    m.decide(gate["approval_id"])
    out = m.make(task, COPY, args)
    assert m.make(task, COPY, args) == out and out["title"] == "Falcon model"
    copy = ok(m.s.get(f"/v1/scenarios/{out['link'].rpartition('/')[2]}", params={"viewer": m.id("joe")}))
    assert copy["version"] == 1 and copy["scenario_id"] != calc
    assert "through an agent" in json.dumps(copy["versions"]) and m.id("ivy") in json.dumps(copy["versions"])
    assert len(ok(m.s.get(f"/v1/spaces/{deal}/scenarios", params={"viewer": m.id("joe")}))) == 1
    m.done(task)


def test_a_diagram_can_be_copied_too_and_into_this_room(m):
    made = ok(
        m.s.post(
            f"/v1/spaces/{m.shared}/diagrams", json={"created_by": m.id("ivy"), "title": "Zebra structure"}
        ),
        201,
    )
    task, args = m.run(), {"item": made["diagram_id"], "room": m.mine}
    out = m.confirmed(task, COPY, args)
    assert out["link"].startswith("/diagrams/") and out["title"] == "Zebra structure"
    assert ok(m.s.get(f"/v1{out['link']}", params={"viewer": m.id("ivy")}))["space_id"] == m.mine
    m.done(task)


def test_figure_sources_stay_behind_and_edits_made_since_are_not_taken_along(m):
    calc, deal = m.calculator(m.mine), m.make_room("Later", "ivy", "joe")
    src = {"server": "docs", "object_ref": "d1", "title": "Leopard side letter"}
    m.f.sql(
        "update artifact set inline_content = jsonb_set(inline_content::jsonb, '{inputs,0,source}', %s::jsonb)::text where artifact_id = %s",
        json.dumps(src),
        calc,
    )
    task, args = m.run(), {"item": calc, "room": deal}
    aid = m.ask(task, COPY, args)["approval_id"]
    v2 = {"actor": m.id("ivy"), "title": "Falcon model two", "base_version": 1}
    m.s.post(f"/v1/scenarios/{calc}/versions", json=v2)
    m.decide(aid)
    new = m.make(task, COPY, args)["link"].rpartition("/")[2]
    stored = m.f.sql("select title, inline_content from artifact where artifact_id = %s", new)[0]
    assert stored["title"] == "Falcon model" and "Leopard" not in stored["inline_content"]
    m.done(task)


def test_only_what_they_can_open_and_only_to_their_own_open_rooms(m):
    theirs = m.make_room("Not hers", "joe", "kim")
    calc = m.calculator(m.mine)
    hidden = ok(
        m.s.post(
            f"/v1/spaces/{theirs}/scenarios", json={"created_by": m.id("joe"), "document": _simple_doc()}
        ),
        201,
    )["scenario_id"]
    shut = m.make_room("Shut", "ivy", "joe")
    m.f.sql("update space set archived_at = now() where space_id = %s", shut)
    for _ in range(2):
        m.make_room("Twin", "ivy", "joe")
    task = m.run()
    for n, (item, room, why) in enumerate(
        (
            (hidden, m.shared, "no calculator or diagram"),
            ("art_nothing", m.shared, "no calculator or diagram"),
            (calc, theirs, "none of this person's open rooms"),
            (calc, f"Not hers {m.tag}", "none of this person's open rooms"),
            (calc, shut, "none of this person's open rooms"),
            (calc, f"Twin {m.tag}", "more than one"),
            (calc, m.mine, "already in that room"),
            ("the falcon one", m.shared, "id or link"),
            ("", m.shared, "item"),
        )
    ):
        out = m.ask(task, COPY, {"item": item, "room": room}, f"n{n}")
        assert out["status"] == "declined" and why in out["reason"], (item, room, out)
    m.f.sql("update artifact set label_ids = %s where artifact_id = %s", [m.label], calc)
    out = m.ask(task, COPY, {"item": calc, "room": m.shared})
    assert out["status"] == "declined" and "not everyone" in out["reason"], "Joe may not read it"
    m.done(task)


def test_access_is_checked_again_and_nobody_new_sees_it_unasked(m):
    calc = m.calculator(m.mine)
    room = m.make_room("Moving", "joe", "ivy")
    task, args = m.run(), {"item": calc, "room": room}
    m.decide(m.ask(task, COPY, args)["approval_id"])
    m.add_member(room, "kim", by="joe")
    assert "somebody joined" in m.make(task, COPY, args, status=409)["detail"]
    again = m.ask(task, COPY, args, "c2")["approval_id"]
    assert "Kim Ortega" in m.card(again)["Who can see it"]
    m.decide(again)
    m.remove_member(room, "ivy", by="joe")
    m.make(task, COPY, args, "c2", status=404)
    assert ok(m.s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": m.id("joe")})) == []
    m.done(task)
