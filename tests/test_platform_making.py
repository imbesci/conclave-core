"""What an agent makes for a person outside its own conversation: copies, review grids and posts. Only where they could
make it themselves, only as shown on the card, and never where somebody may not read what it is made from."""

from __future__ import annotations

import json
import uuid

import pytest
from conftest import ok
from test_confirmations import Desk
from test_scenarios import _simple_doc

COPY, GRID, POST = "conclave.copy_to_room", "conclave.create_grid", "conclave.post_to_room"
LAW = {"title": "Law", "question": "Which law governs it?"}


class Maker(Desk):
    def __init__(self, apps) -> None:
        super().__init__(apps)
        self.maker = f"maker{uuid.uuid4().hex[:6]}"
        ok(self.s.post("/v1/agent-definitions", json={"role": self.maker, "version": 1, "tools": ["conclave.*"], "description": "t"}))

    def run(self, room: str | None = None, who: str = "ivy") -> str:
        return self.f.task(room or self.mine, self.id(who), role=self.maker)["task_id"]

    def ask(self, task: str, tool: str, args: dict, call: str = "c1") -> dict:
        return ok(self.s.post("/v1/tasks/check-tool-approval", json={"task_id": task, "tool": tool, "args": args, "call_id": call}))

    def make(self, task: str, tool: str, args: dict, call: str = "c1", status: int = 200) -> dict:
        path = tool.removeprefix("conclave.").replace("_", "-")
        return ok(self.s.post(f"/v1/tasks/{task}/conclave/{path}", json={**args, "call_id": call}), status)

    def confirmed(self, task: str, tool: str, args: dict, call: str = "c1") -> dict:
        gate = self.ask(task, tool, args, call)
        assert gate["status"] == "approval_required", gate
        self.decide(gate["approval_id"])
        return self.make(task, tool, args, call)

    def card(self, approval: str, who: str = "ivy") -> dict:
        confirm = ok(self.read(approval, who))["summary"]["confirm"]
        return {**dict(confirm["fields"]), "text": confirm["text"], "link": confirm.get("link")}

    def read_run(self, task: str) -> None:
        body = {"server": "docs", "items": [{"label_id": self.label, "object_ref": "doc1", "evidence": {"title": "Secret"}}]}
        ok(self.s.post(f"/v1/tasks/{task}/reads", json=body))

    def calculator(self, room: str, title: str = "Falcon model") -> str:
        body = {"created_by": self.id("ivy"), "document": _simple_doc(title)}
        return ok(self.s.post(f"/v1/spaces/{room}/scenarios", json=body), 201)["scenario_id"]

    def grids(self, room: str, who: str) -> list[dict]:
        return ok(self.s.get("/v1/grids", params={"viewer": self.id(who), "space_id": room}))


@pytest.fixture(scope="module")
def m(apps):
    desk = Maker(apps)
    yield desk
    desk.f.sql("update agent_launch set status = 'cancelled' where space_id in (select space_id from space where created_by = %s)", desk.id("ivy"))


@pytest.fixture
def senior_room(m):
    """A division room with a rule that Kim's role approves every post there."""
    tag = uuid.uuid4().hex[:6]
    div, role, name = f"div{tag}", f"r{tag}", f"Head {tag}"
    ok(m.s.post("/v1/divisions", json={"actor": "system", "division_id": div, "display_name": div, "group_ids": [m.group]}))
    m.f.sql("insert into access_role (role_id, name) values (%s, %s)", role, name)
    m.f.sql("insert into access_role_member values (%s, %s, %s, 'system')", m.id("kim"), role, div)
    room = m.f.space(m.id("ivy"), [m.id("kim")], name=f"Desk {tag}", kind="division", admission=[[m.group]], division_id=div)
    rule = ok(m.s.post("/v1/approval-policies", json={
        "actor": "system", "name": f"Posts {tag}", "owner_tier": "division", "division_id": div, "tool_pattern": POST,
        "stages": [{"role": "access_role", "role_id": role}],
    }))["policy_id"]  # fmt: skip
    yield room, role, name, rule
    m.f.sql("delete from approval_policy where policy_id = %s", rule)


# ---------------------------------------------------------------- copies
def test_a_calculator_goes_to_the_room_on_the_card_and_only_once(m):
    calc, deal = m.calculator(m.mine), m.make_room("Copy deal", "joe", "ivy")
    task, args = m.run(), {"item": f"/scenarios/{calc}", "room": f"copy DEAL {m.tag}"}
    gate = m.ask(task, COPY, args)
    shown = m.card(gate["approval_id"])
    assert shown["Room"] == f"Copy deal {m.tag}" and shown["Who can see it"] == f"You, Joe Quill {m.tag}"
    assert shown["What"] == "Falcon model (calculator, version 1)" and shown["link"]["href"] == f"/scenarios/{calc}"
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
    made = ok(m.s.post(f"/v1/spaces/{m.shared}/diagrams", json={"created_by": m.id("ivy"), "title": "Zebra structure"}), 201)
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
        json.dumps(src), calc,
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
    hidden = ok(m.s.post(f"/v1/spaces/{theirs}/scenarios", json={"created_by": m.id("joe"), "document": _simple_doc()}), 201)["scenario_id"]
    shut = m.make_room("Shut", "ivy", "joe")
    m.f.sql("update space set archived_at = now() where space_id = %s", shut)
    for _ in range(2):
        m.make_room("Twin", "ivy", "joe")
    task = m.run()
    for n, (item, room, why) in enumerate((
        (hidden, m.shared, "no calculator or diagram"), ("art_nothing", m.shared, "no calculator or diagram"),
        (calc, theirs, "none of this person's open rooms"), (calc, f"Not hers {m.tag}", "none of this person's open rooms"),
        (calc, shut, "none of this person's open rooms"), (calc, f"Twin {m.tag}", "more than one"), (calc, m.mine, "already in that room"),
        ("the falcon one", m.shared, "id or link"), ("", m.shared, "item"),
    )):  # fmt: skip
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


# ---------------------------------------------------------------- review grids
def test_a_grid_asks_exactly_the_files_and_questions_on_the_card(m):
    room = m.make_room("Contracts", "ivy", "joe")
    for name in ("North agreement.pdf", "South agreement.pdf", "Budget.xlsx"):
        m.f.upload(room, m.id("ivy"), name)
    task = m.run()
    kind = {"title": "Kind", "question": "Which kind?", "answer_type": "choice", "options": ["A", "B"], "guidance": "See page 1"}
    args = {"title": "Contracts review", "questions": [LAW, kind], "files": ["*AGREEMENT*"], "room": room}
    aid = m.ask(task, GRID, args)["approval_id"]
    shown = m.card(aid)
    assert (shown["Files"], shown["Questions"], shown["What happens"]) == ("2", "2", "Agents work out 4 answers")
    for words in ("1. Law: Which law governs it?", "one of: A, B", "See page 1", "- North agreement.pdf", "- South agreement.pdf"):
        assert words in shown["text"], words
    assert "Budget" not in shown["text"] and m.grids(room, "ivy") == []
    m.f.upload(room, m.id("ivy"), "East agreement.pdf")  # matches too, but wasn't on the card
    m.decide(aid)
    out = m.make(task, GRID, args)
    assert m.make(task, GRID, args) == out
    [grid] = m.grids(room, "joe")
    assert grid["title"] == "Contracts review" and out["link"] == f"/grids/{grid['grid_id']}" and grid["created_by"] == m.id("ivy")
    assert ok(m.s.get(f"/v1/grids/{grid['grid_id']}", params={"viewer": m.id("joe")}))["agent_made_for"] == f"Ivy Marsh {m.tag}"
    rows = ok(m.s.get(f"/v1/grids/{grid['grid_id']}/rows", params={"viewer": m.id("joe")}))["rows"]
    assert {r["name"] for r in rows} == {"North agreement.pdf", "South agreement.pdf"}
    m.done(task)


def test_a_grid_for_this_room_is_shown_to_everyone_here(m):
    room = m.make_room("Here", "ivy", "joe")
    file = m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task = m.run(room)
    gate = m.ask(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    card = next(c for c in m.cards(room, "joe") if c["approval_id"] == gate["approval_id"])
    assert dict(card["confirm"]["fields"])["Title"] == "Lease terms" and "args_preview" not in card and "plan" not in card
    m.decide(gate["approval_id"], "joe", status=403)
    m.decide(gate["approval_id"])
    out = m.make(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    assert out["title"] == "Lease terms"
    m.done(task)
    # A file that Joe may not read is not named to him.
    m.f.sql("update artifact set label_ids = %s where artifact_id = %s", [m.label], file)
    task = m.run(room)
    gate = m.ask(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    card = next(c for c in m.cards(room, "joe") if c["approval_id"] == gate["approval_id"])
    assert card == {"approval_id": gate["approval_id"], "scoped": True, "waiting_for": f"Ivy Marsh {m.tag}"}
    m.done(task)


def test_a_grid_that_cannot_be_made_is_refused_with_the_reason(m):
    room, empty = m.make_room("Partly", "ivy", "joe"), m.make_room("Empty", "ivy")
    m.f.upload(room, m.id("ivy"), "Old.pdf")
    m.add_member(room, "kim")
    task = m.run()
    base = {"title": "T", "questions": [LAW]}
    for n, (args, why) in enumerate((
        ({**base, "room": empty}, "no files"), ({**base, "room": room}, "no files"),
        ({**base, "room": room, "files": ["Old.pdf"]}, "upload it again"), ({**base, "room": room, "files": ["Gone.pdf"]}, "Gone.pdf"),
        ({"title": "T", "questions": [], "room": room}, "questions"),
        ({"title": "T", "questions": [{**LAW, "answer_type": "choice"}], "room": room}, "at least two choices"),
    )):  # fmt: skip
        if "choices" in why:
            m.f.upload(room, m.id("ivy"), "New.pdf")
        out = m.ask(task, GRID, args, f"n{n}")
        assert out["status"] == "declined" and why in out["reason"], out
    m.read_run(task)
    out = m.ask(task, GRID, {**base, "room": room})
    assert out["status"] == "declined" and "not everyone" in out["reason"]
    m.done(task)


# ---------------------------------------------------------------- posts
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
    posts = [x for x in ok(m.s.get(f"/v1/spaces/{deal}/messages", params={"viewer": m.id("joe")})) if x["kind"] == "agent"]
    assert len(posts) == 1 and posts[0]["body"]["text"] == args["text"] and posts[0]["body"]["shared_by"] == m.id("ivy")
    assert out["link"] == f"/spaces/{deal}/messages/{posts[0]['message_id']}" and "title" not in out
    # Its own answer is still to come, and the post isn't taken for it.
    done = ok(m.s.post(f"/v1/tasks/{task}/deliver", json={"author": f"agent:{m.maker}", "body": {"text": "Posted."}}))
    assert done["space_id"] == m.mine and done["message_id"] != posts[0]["message_id"]
    # Shared on from there, it goes by the ordinary rules.
    ok(m.s.post(f"/v1/messages/{posts[0]['message_id']}/share", json={"target_space_id": m.shared, "shared_by": m.id("joe")}))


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
    [post] = [x for x in ok(m.s.get(f"/v1/spaces/{deal}/messages", params={"viewer": m.id("kim")})) if x["kind"] == "agent"]
    assert post["body"]["text"] == "Zebra closes on Friday" and post["body"]["shared_from_message_id"] == last
    m.f.sql("update message set label_ids = %s where message_id = %s", [m.label], last)
    out = m.ask(task, POST, {"room": m.shared, "answer": f"/spaces/{room}/messages/{last}"}, "c2")
    assert out["status"] == "declined" and "Not everyone" in out["reason"]
    for args in ({"room": deal, "text": "a", "answer": last}, {"room": room, "text": "a"}, {"room": deal, "answer": "msg_none"}):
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
    m.f.sql("insert into space_verification (space_id, mode, changed_by) values (%s, 'required', %s)", deal, m.id("ivy"))
    with m.tx() as conn:
        from session_svc.send_gate import room_modes

        assert room_modes(conn, deal)["effective"] == "required"
    out = m.ask(task, POST, args)
    assert out["status"] == "declined" and "have to be checked" in out["reason"]
    m.done(task)


# ---------------------------------------------------------------- all of them
def test_others_here_learn_nothing_and_limits_and_switches_hold(m):
    deal = m.make_room("Zebra", "ivy", "kim")
    task = m.run(m.shared)
    gates = [m.ask(task, POST, {"room": deal, "text": f"Leopard {i}"}, f"c{i}") for i in range(4)]
    assert [g["status"] for g in gates] == ["approval_required"] * 3 + ["declined"]
    aid = gates[0]["approval_id"]
    assert next(c for c in m.cards(m.shared, "joe") if c["approval_id"] == aid) == {
        "approval_id": aid, "scoped": True, "waiting_for": f"Ivy Marsh {m.tag}",
    }  # fmt: skip
    run = json.dumps(ok(m.s.get(f"/v1/tasks/{task}/details", params={"viewer": m.id("joe")})), default=str).lower()
    assert "zebra" not in run and "leopard" not in run
    child = ok(m.s.post("/v1/tasks", json={"parent_task_id": task, "agent_role": m.maker}))["task_id"]
    for tool, args in ((POST, {"room": deal, "text": "x"}), (COPY, {"item": "art_1", "room": deal}), (GRID, {"title": "t", "questions": [LAW]})):
        assert m.ask(child, tool, args)["status"] == "blocked"
        m.make(child, tool, args, status=403)
        key = f"platform_tools.{tool.removeprefix('conclave.')}"
        m.f.sql("update feature_flag set default_enabled = false where feature_key = %s", key)
        try:
            with m.tx() as conn:
                from session_svc.features import ensure_feature_catalog

                ensure_feature_catalog(conn)
            m.f.sql("update feature_flag set default_enabled = false where feature_key = %s", key)
            assert m.ask(task, tool, args, "off")["status"] == "blocked"
        finally:
            m.f.sql("update feature_flag set default_enabled = true where feature_key = %s", key)
    m.done(task)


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
    m.f.sql("delete from access_role_member where role_id = %s", role)
    out = m.ask(task, POST, args, "c2")
    assert out["status"] == "declined" and name in out["reason"]
    m.f.sql("""update approval_policy set stages = '[{"role": "peer"}]' where policy_id = %s""", rule)
    out = m.ask(task, POST, args, "c3")
    assert out["status"] == "declined" and "another of its members" in out["reason"]
    m.done(task)


def test_somebody_senior_has_to_be_allowed_to_read_what_is_moved(m):
    """The run hasn't read the calculator, so its labels have to count by themselves."""
    tag = uuid.uuid4().hex[:6]
    m.f.sql("insert into access_role (role_id, name) values (%s, %s)", f"r{tag}", f"Head {tag}")
    m.f.sql("insert into access_role_member values (%s, %s, '*', 'system')", m.id("lee"), f"r{tag}")
    room, target = m.make_room("From", "ivy", "kim"), m.make_room("To", "ivy", "kim")
    calc = m.calculator(room)
    m.f.sql("update artifact set label_ids = %s where artifact_id = %s", [m.label], calc)
    rule = ok(m.s.post("/v1/approval-policies", json={
        "actor": "system", "name": f"Copies {tag}", "owner_tier": "platform", "tool_pattern": COPY,
        "stages": [{"role": "access_role", "role_id": f"r{tag}"}],
    }))  # fmt: skip
    try:
        task, args = m.run(room), {"item": calc, "room": target}
        out = m.ask(task, COPY, args)
        assert out["status"] == "declined" and f"Head {tag}" in out["reason"]
        m.f.sql("insert into access_role_member values (%s, %s, '*', 'system')", m.id("kim"), f"r{tag}")
        aid = m.ask(task, COPY, args)["approval_id"]
        m.decide(aid)
        m.decide(aid, "lee", status=403)
        assert m.decide(aid, "kim")["status"] == "approved"
        m.make(task, COPY, args)
        m.done(task)
    finally:
        m.f.sql("delete from approval_policy where policy_id = %s", rule["policy_id"])
