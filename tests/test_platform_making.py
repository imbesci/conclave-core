"""What an agent makes for a person outside its own conversation: copies, review grids and posts. Only where they could
make it themselves, only as shown on the card, and never where somebody may not read what it is made from."""

from __future__ import annotations

import json
import threading
import time
import uuid
from contextlib import contextmanager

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
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={"role": self.maker, "version": 1, "tools": ["conclave.*"], "description": "t"},
            )
        )

    def run(self, room: str | None = None, who: str = "ivy") -> str:
        return self.f.task(room or self.mine, self.id(who), role=self.maker)["task_id"]

    def ask(self, task: str, tool: str, args: dict, call: str = "c1") -> dict:
        return ok(
            self.s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": task, "tool": tool, "args": args, "call_id": call},
            )
        )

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
        body = {
            "server": "docs",
            "items": [{"label_id": self.label, "object_ref": "doc1", "evidence": {"title": "Secret"}}],
        }
        ok(self.s.post(f"/v1/tasks/{task}/reads", json=body))

    def calculator(self, room: str, title: str = "Falcon model") -> str:
        body = {"created_by": self.id("ivy"), "document": _simple_doc(title)}
        return ok(self.s.post(f"/v1/spaces/{room}/scenarios", json=body), 201)["scenario_id"]

    @contextmanager
    def rule(self, tool: str, *stages: dict, room: str | None = None):
        """A rule of the firm that asks for these steps, everywhere or in one room, while it lasts."""
        body = {
            "actor": "system",
            "name": f"Rule {uuid.uuid4().hex[:6]}",
            "owner_tier": "platform",
            "tool_pattern": tool,
            "stages": list(stages),
        }
        made = ok(self.s.post("/v1/approval-policies", json=body))["policy_id"]
        self.f.sql("update approval_policy set space_id = %s where policy_id = %s", room, made)
        try:
            yield
        finally:
            self.f.sql("delete from approval_policy where policy_id = %s", made)

    @contextmanager
    def off(self, feature: str, room: str):
        """A feature that is off in one room only."""
        from session_svc.features.evaluation import ensure_feature_catalog

        with self.tx() as conn:
            ensure_feature_catalog(conn)
        rid = f"ffr_{uuid.uuid4().hex[:8]}"
        self.f.sql(
            "insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect) values (%s, %s, 'space', %s, 'deny')",
            rid,
            feature,
            room,
        )
        try:
            yield
        finally:
            self.f.sql("delete from feature_flag_rule where rule_id = %s", rid)

    def give(self, who: str) -> dict:
        """A role of the firm's own for one person, as an approval step."""
        role = f"r{uuid.uuid4().hex[:6]}"
        self.f.sql("insert into access_role (role_id, name) values (%s, %s)", role, f"Head {role}")
        self.f.sql(
            "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, '*', 'system')",
            self.id(who),
            role,
        )
        return {"role": "access_role", "role_id": role}

    def decide_as_if_first_step_done(self, approval: str, role: str) -> None:
        """An approval as it stood before such a step was refused: the person confirmed, and ``role`` is next."""
        self.f.sql(
            """update approval set current_stage = 1, stages = jsonb_set(stages, '{0,status}', '"approved"')
                 || jsonb_build_array(jsonb_build_object('stage', 2, 'role', %s::text, 'status', 'pending'))
               where approval_id = %s""",
            role,
            approval,
        )

    def told(self, approval: str) -> set[str]:
        """Who is notified that an approval waits."""
        from session_svc.notifications.event_notices.settling import deciders, load_approval

        with self.tx() as conn:
            return set(deciders(conn, load_approval(conn, approval)))

    def grids(self, room: str, who: str) -> list[dict]:
        return ok(self.s.get("/v1/grids", params={"viewer": self.id(who), "space_id": room}))


@pytest.fixture(scope="module")
def m(apps):
    desk = Maker(apps)
    yield desk
    desk.f.sql(
        "update agent_launch set status = 'cancelled' where space_id in (select space_id from space where created_by = %s)",
        desk.id("ivy"),
    )


@pytest.fixture
def senior_room(m):
    """A division room with a rule that Kim's role approves every post there."""
    tag = uuid.uuid4().hex[:6]
    div, role, name = f"div{tag}", f"r{tag}", f"Head {tag}"
    ok(
        m.s.post(
            "/v1/divisions",
            json={"actor": "system", "division_id": div, "display_name": div, "group_ids": [m.group]},
        )
    )
    m.f.sql("insert into access_role (role_id, name) values (%s, %s)", role, name)
    m.f.sql(
        "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, %s, 'system')",
        m.id("kim"),
        role,
        div,
    )
    room = m.f.space(
        m.id("ivy"),
        [m.id("kim")],
        name=f"Desk {tag}",
        kind="division",
        admission=[[m.group]],
        division_id=div,
    )
    rule = ok(
        m.s.post(
            "/v1/approval-policies",
            json={
                "actor": "system",
                "name": f"Posts {tag}",
                "owner_tier": "division",
                "division_id": div,
                "tool_pattern": POST,
                "stages": [{"role": "access_role", "role_id": role}],
            },
        )
    )["policy_id"]
    yield room, role, name, rule
    m.f.sql("delete from approval_policy where policy_id = %s", rule)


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


def test_a_grid_asks_exactly_the_files_and_questions_on_the_card(m):
    room = m.make_room("Contracts", "ivy", "joe")
    for name in ("North agreement.pdf", "South agreement.pdf", "Budget.xlsx"):
        m.f.upload(room, m.id("ivy"), name)
    task = m.run()
    kind = {
        "title": "Kind",
        "question": "Which kind?",
        "answer_type": "choice",
        "options": ["A", "B"],
        "guidance": "See page 1",
    }
    args = {"title": "Contracts review", "questions": [LAW, kind], "files": ["*AGREEMENT*"], "room": room}
    aid = m.ask(task, GRID, args)["approval_id"]
    shown = m.card(aid)
    assert (shown["Files"], shown["Questions"], shown["What happens"]) == (
        "2",
        "2",
        "Agents work out 4 answers",
    )
    for words in (
        "1. Law: Which law governs it?",
        "one of: A, B",
        "See page 1",
        "- North agreement.pdf",
        "- South agreement.pdf",
    ):
        assert words in shown["text"], words
    assert "Budget" not in shown["text"] and m.grids(room, "ivy") == []
    m.f.upload(room, m.id("ivy"), "East agreement.pdf")
    m.decide(aid)
    out = m.make(task, GRID, args)
    assert m.make(task, GRID, args) == out
    [grid] = m.grids(room, "joe")
    assert (
        grid["title"] == "Contracts review"
        and out["link"] == f"/grids/{grid['grid_id']}"
        and grid["created_by"] == m.id("ivy")
    )
    assert (
        ok(m.s.get(f"/v1/grids/{grid['grid_id']}", params={"viewer": m.id("joe")}))["agent_made_for"]
        == f"Ivy Marsh {m.tag}"
    )
    rows = ok(m.s.get(f"/v1/grids/{grid['grid_id']}/rows", params={"viewer": m.id("joe")}))["rows"]
    assert {r["name"] for r in rows} == {"North agreement.pdf", "South agreement.pdf"}
    m.done(task)


def test_a_grid_for_this_room_is_shown_to_everyone_here(m):
    room = m.make_room("Here", "ivy", "joe")
    file = m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task = m.run(room)
    gate = m.ask(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    card = next(c for c in m.cards(room, "joe") if c["approval_id"] == gate["approval_id"])
    assert (
        dict(card["confirm"]["fields"])["Title"] == "Lease terms"
        and "args_preview" not in card
        and "plan" not in card
    )
    m.decide(gate["approval_id"], "joe", status=403)
    m.decide(gate["approval_id"])
    out = m.make(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    assert out["title"] == "Lease terms"
    m.done(task)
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
    for n, (args, why) in enumerate(
        (
            ({**base, "room": empty}, "no files"),
            ({**base, "room": room}, "no files"),
            ({**base, "room": room, "files": ["Old.pdf"]}, "can't read Old.pdf, uploaded before"),
            ({**base, "room": room, "files": ["Gone.pdf"]}, "Gone.pdf"),
            ({"title": "T", "questions": [], "room": room}, "questions"),
            (
                {"title": "T", "questions": [{**LAW, "answer_type": "choice"}], "room": room},
                "at least two choices",
            ),
        )
    ):
        if "choices" in why:
            m.f.upload(room, m.id("ivy"), "New.pdf")
        out = m.ask(task, GRID, args, f"n{n}")
        assert out["status"] == "declined" and why in out["reason"], out
    m.read_run(task)
    out = m.ask(task, GRID, {**base, "room": room})
    assert out["status"] == "declined" and "not everyone" in out["reason"]
    m.done(task)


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
    from session_svc.calculators.scenarios import copying
    from session_svc.calculators.scenarios.routes import versions
    from session_svc.diagrams import copying
    from session_svc.diagrams.routes import live_ops, versions

    monkeypatch.setattr(copying, "_division_upload_labels", lambda _conn, _space: [m.label])
    monkeypatch.setattr(versions, "_division_upload_labels", lambda _conn, _space: [m.label])
    monkeypatch.setattr(copying, "_division_upload_labels", lambda _conn, _space: [m.label])
    monkeypatch.setattr(live_ops, "_division_upload_labels", lambda _conn, _space: [m.label])
    monkeypatch.setattr(versions, "_division_upload_labels", lambda _conn, _space: [m.label])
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
