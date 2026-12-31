"""An agent that starts a session for a person: only what they confirmed, once, and nobody else learns what it was.

And approval steps for a role: somebody senior decides after the person, never instead of them.
"""

from __future__ import annotations

import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from session_svc.notifications.morning_brief.building import brief_lines

from tests.conftest import ok
from tests.search.helpers import World

TOOL = "conclave.start_session"


class Desk(World):
    def __init__(self, apps) -> None:
        super().__init__(apps)
        self.role = f"starter{uuid.uuid4().hex[:6]}"
        for role, version, tools in (
            (self.role, 1, [TOOL, "actions.email_send"]),
            ("lead", 0, ["store1.search", TOOL]),
        ):
            ok(
                self.s.post(
                    "/v1/agent-definitions",
                    json={"role": role, "version": version, "tools": tools, "description": "t"},
                )
            )
        self.mine = self.f.space(self.id("ivy"), name="Ivy alone", kind="personal")
        self.shared = self.make_room("Shared", "ivy", "joe")

    def run(self, room: str | None = None, who: str = "ivy") -> str:
        return self.f.task(room or self.mine, self.id(who), role=self.role)["task_id"]

    def gate(
        self,
        task: str,
        title: str = "Covenant review",
        brief: str = "Check the reset dates.",
        call: str = "c1",
        **kw,
    ) -> dict:
        body = {
            "task_id": task,
            "tool": TOOL,
            "args": {"title": title, "brief": brief},
            "call_id": call,
            **kw,
        }
        return ok(self.s.post("/v1/tasks/check-tool-approval", json=body))

    def start(
        self,
        task: str,
        title: str = "Covenant review",
        brief: str = "Check the reset dates.",
        call: str = "c1",
        status: int = 200,
    ):
        body = {"title": title, "brief": brief, "call_id": call}
        return ok(self.s.post(f"/v1/tasks/{task}/conclave/start-session", json=body), status)

    def decide(self, approval: str, who: str = "ivy", allow: bool = True, status: int = 200) -> dict:
        body = {"principal_id": self.id(who), "allow": allow}
        return ok(self.s.post(f"/v1/approvals/{approval}/decide", json=body), status)

    def read(self, approval: str, who: str):
        return self.s.get(f"/v1/approvals/{approval}", params={"viewer": self.id(who)})

    def inbox(self, who: str) -> set[str]:
        return {
            a["approval_id"]
            for a in ok(self.s.get("/v1/inbox", params={"principal_id": self.id(who)}))["approvals"]
        }

    def sessions(self, who: str = "ivy") -> int:
        return self.f.sql(
            "select count(*) as n from space where created_by = %s and kind = 'personal'", self.id(who)
        )[0]["n"]

    def cards(self, room: str, who: str) -> list[dict]:
        rows = ok(self.s.get(f"/v1/spaces/{room}/messages", params={"viewer": self.id(who)}))
        return [m["body"] for m in rows if m["kind"] == "approval"]

    def done(self, *tasks: str) -> None:
        self.f.sql("update task set status = 'done' where root_task_id = any(%s)", list(tasks))


@pytest.fixture(scope="module")
def d(apps):
    desk = Desk(apps)
    yield desk
    desk.f.sql("update agent_launch set status = 'cancelled' where requested_by = %s", desk.id("ivy"))


@pytest.fixture
def senior(d):
    """A division with a room, a role of the firm's own, and a rule that it approves sessions started from there."""
    tag = uuid.uuid4().hex[:6]
    div, other, role = f"div{tag}", f"oth{tag}", f"role_{tag}"
    for x in (div, other):
        ok(
            d.s.post(
                "/v1/divisions",
                json={"actor": "system", "division_id": x, "display_name": x, "group_ids": [d.group]},
            )
        )
    d.f.sql("insert into access_role (role_id, name) values (%s, %s)", role, f"Desk head {tag}")
    room = d.f.space(
        d.id("ivy"),
        [d.id("kim")],
        name=f"Desk {tag}",
        kind="division",
        admission=[[d.group]],
        division_id=div,
    )

    class S:
        def give(self, who: str, scope: str = div) -> None:
            d.f.sql(
                "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, %s, 'system')",
                d.id(who),
                role,
                scope,
            )

        def rule(self, tool: str = TOOL, stages: list | None = None, status: int = 200, **kw):
            body = {
                "actor": "system",
                "name": f"Rule {tag}",
                "owner_tier": "division",
                "division_id": div,
                "tool_pattern": tool,
                "stages": stages or [{"role": "access_role", "role_id": role}],
                **kw,
            }
            return ok(d.s.post("/v1/approval-policies", json=body), status)

    s = S()
    s.div, s.other, s.role, s.room, s.name = div, other, role, room, f"Desk head {tag}"
    yield s
    d.f.sql("delete from approval_policy where division_id = %s", div)


def test_nothing_happens_until_the_person_confirms_and_then_exactly_once(d):
    before, task = d.sessions(), d.run()
    assert "confirmed" in d.start(task, status=403)["detail"]
    gate = d.gate(task)
    assert gate["status"] == "approval_required" and [s["role"] for s in gate["stages"]] == ["requester"]
    d.start(task, status=403)
    seen = ok(d.read(gate["approval_id"], "ivy"))["summary"]
    assert (
        seen["confirm"]["text"] == "Check the reset dates."
        and ["Title", "Covenant review"] in seen["confirm"]["fields"]
    )
    assert gate["approval_id"] in d.inbox("ivy") and d.sessions() == before

    d.decide(gate["approval_id"])
    assert d.gate(task)["status"] == "approved"
    out = d.start(task)
    assert d.start(task) == out and d.sessions() == before + 1
    assert out["title"] == "Covenant review" and "[title](link)" in out["note"]
    new = out["link"].removeprefix("/spaces/")
    space = d.f.sql("select * from space where space_id = %s", new)[0]
    assert (space["kind"], space["name"], space["created_by"]) == ("personal", "Covenant review", d.id("ivy"))
    asked = d.f.sql("select * from message where space_id = %s and kind = 'task'", new)
    assert len(asked) == 1 and asked[0]["body"] == {
        "prompt": "Check the reset dates.",
        "role": "lead",
        "by_agent": True,
    }
    launch = d.f.sql("select * from agent_launch where task_id = %s", asked[0]["task_id"])
    assert (
        len(launch) == 1
        and launch[0]["prompt"] == "Check the reset dates."
        and launch[0]["requested_by"] == d.id("ivy")
    )
    made = d.f.sql("select * from agent_made where object_id = %s", new)[0]
    assert (made["made_for"], made["approval_id"]) == (d.id("ivy"), gate["approval_id"])
    logged = d.f.sql(
        "select * from audit_event where stream = 'agent_made' and record_id = %s", made["made_id"]
    )
    assert "through an agent" in json.dumps(logged[0]["record"])
    d.done(task)


def test_a_confirmation_covers_only_what_was_on_the_card(d):
    task = d.run()
    first = d.gate(task)["approval_id"]
    d.decide(first)
    d.start(task, brief="Check the reset dates and send them to Kim.", status=403)
    d.start(task, call="c2", status=403)
    other = d.gate(task, brief="Something else")
    assert other["status"] == "approval_required" and other["approval_id"] != first
    d.decide(other["approval_id"], allow=False)
    assert d.gate(task, brief="Something else")["status"] == "declined"
    d.start(task, brief="Something else", status=403)
    d.done(task)


def test_the_room_sees_only_that_it_waits_for_somebody(d):
    task = d.run(d.shared)
    gate = d.gate(task, title="Zebra exit", brief="Zebra price is 12")
    aid = gate["approval_id"]
    ivy = f"Ivy Marsh {d.tag}"
    for who in ("ivy", "joe"):
        card = next(c for c in d.cards(d.shared, who) if c["approval_id"] == aid)
        assert card == {"approval_id": aid, "scoped": True, "waiting_for": ivy}
    assert d.read(aid, "joe").status_code == 403 and aid not in d.inbox("joe")
    assert ok(d.read(aid, "ivy"))["summary"]["args"]["brief"] == "Zebra price is 12"
    run = ok(d.s.get(f"/v1/tasks/{task}/details", params={"viewer": d.id("joe")}))
    mine = next(a for a in run["approvals"] if a["approval_id"] == aid)
    assert (
        mine["tool"] == ""
        and "zebra" not in json.dumps(run, default=str).lower()
        and TOOL not in json.dumps(mine, default=str)
    )
    d.decide(aid, "joe", status=403)
    d.decide(aid)
    assert next(c for c in d.cards(d.shared, "joe") if c["approval_id"] == aid)["waiting_for"] is None
    out = d.start(task, title="Zebra exit", brief="Zebra price is 12")
    assert out == d.start(task, title="Zebra exit", brief="Zebra price is 12")
    assert (
        "title" not in out
        and "zebra" not in json.dumps(out).lower()
        and "[your new session](link)" in out["note"]
    )
    new = out["link"].removeprefix("/spaces/")
    assert d.s.get(f"/v1/spaces/{new}/messages", params={"viewer": d.id("joe")}).status_code in (403, 404)
    d.done(task)


def test_no_connected_channel_hears_of_it(d):
    room = d.make_room("Linked", "ivy", "joe")
    d.f.sql(
        """insert into channel_binding (binding_id, space_id, provider, external_channel_id, external_channel_name,
                                        signing_secret, created_by, post_approvals) values (%s, %s, 'teams', %s, 'c', 'x', %s, true)""",
        f"b{uuid.uuid4().hex[:8]}",
        room,
        uuid.uuid4().hex,
        d.id("ivy"),
    )
    task = d.run(room)
    d.decide(d.gate(task)["approval_id"])
    assert d.f.sql("select 1 from channel_delivery where space_id = %s", room) == []
    d.done(task)


def test_the_brief_stays_as_restricted_as_what_the_agent_had_read(d):
    task = d.run()
    ok(
        d.s.post(
            f"/v1/tasks/{task}/reads",
            json={
                "server": "docs",
                "items": [
                    {
                        "label_id": d.label,
                        "object_ref": "doc1",
                        "evidence": {"kind": "passage", "title": "Secret"},
                    }
                ],
            },
        )
    )
    d.decide(d.gate(task)["approval_id"])
    new = d.start(task)["link"].removeprefix("/spaces/")
    asked = d.f.sql("select * from message where space_id = %s and kind = 'task'", new)[0]
    assert asked["label_ids"] == [d.label]
    reads = d.f.sql("select * from read_log where root_task_id = %s", asked["task_id"])
    assert {r["label_id"] for r in reads} == {d.label}
    assert reads[0]["evidence"] == {"from_space": d.mine, "untrusted": True}
    run = ok(d.s.get(f"/v1/tasks/{asked['task_id']}/details", params={"viewer": d.id("ivy")}))
    assert run["sources"] == []
    d.done(task)


def test_access_lost_while_the_card_waits_means_no(d):
    room = d.make_room("Leaving", "joe", "ivy")
    task = d.run(room)
    aid = d.gate(task)["approval_id"]
    d.decide(aid)
    d.f.sql("delete from space_member where space_id = %s and principal_id = %s", room, d.id("ivy"))
    before = d.sessions()
    assert "no longer in this room" in d.start(task, status=403)["detail"]
    assert d.gate(task)["status"] == "declined" and d.sessions() == before
    d.done(task)


def test_somebody_joining_meanwhile_changes_nothing_for_the_person(d):
    room = d.make_room("Joining", "ivy", "joe")
    task = d.run(room)
    d.decide(d.gate(task)["approval_id"])
    d.add_member(room, "kim")
    d.start(task)
    d.done(task)


def test_limits(d):
    task = d.run()
    cards = [d.gate(task, call=f"c{i}") for i in range(4)]
    assert [c["status"] for c in cards] == ["approval_required"] * 3 + ["declined"] and "at most 3" in cards[
        3
    ]["reason"]
    d.decide(cards[0]["approval_id"], allow=False)
    assert d.gate(task, call="c9")["status"] == "approval_required"
    d.decide(cards[1]["approval_id"])
    new = d.start(task, call="c1")["link"].removeprefix("/spaces/")
    again = d.run(new)
    assert "can't start another" in d.gate(again)["reason"]
    d.start(again, status=403)
    for title, brief in (("", "x"), ("x", " "), ("x" * 121, "x"), ("x", "y" * 8001)):
        assert d.gate(task, title=title, brief=brief, call="z")["status"] == "declined"
    child = ok(d.s.post("/v1/tasks", json={"parent_task_id": task, "agent_role": d.role}))
    assert TOOL not in child["scope"] and d.gate(child["task_id"])["status"] == "blocked"
    d.start(child["task_id"], status=403)
    d.done(task, again)


def test_side_by_side_requests_get_no_more_cards_than_can_start(d):
    task = d.run()
    with ThreadPoolExecutor(6) as pool:
        cards = list(pool.map(lambda i: d.gate(task, call=f"p{i}"), range(6)))
    asked = [i for i, c in enumerate(cards) if c["status"] == "approval_required"]
    assert len(asked) == 3
    for i in asked:
        d.decide(cards[i]["approval_id"])
        d.start(task, call=f"p{i}")
    d.done(task)


def test_a_card_that_lapses_or_is_called_off_waits_for_nobody(d):
    def card(aid):
        return next(c for c in d.cards(d.shared, "joe") if c["approval_id"] == aid)

    task = d.run(d.shared)
    late, off = d.gate(task, call="late")["approval_id"], d.gate(task, call="off")["approval_id"]
    d.f.sql("update approval set expires_at = now() - interval '1 minute' where approval_id = %s", late)
    d.inbox("ivy")
    assert card(late) == {"approval_id": late, "scoped": True, "waiting_for": None}
    assert card(off)["waiting_for"]
    ok(d.s.post(f"/v1/tasks/{task}/status", json={"status": "cancelled"}))
    assert d.f.sql("select status from approval where approval_id = %s", off)[0]["status"] == "cancelled"
    assert card(off)["waiting_for"] is None


def test_only_for_a_person_in_a_conversation_and_only_when_switched_on(d):
    task = d.run()
    d.decide(d.gate(task)["approval_id"])
    d.f.sql("update task set purpose = 'workflow' where task_id = %s", task)
    assert d.gate(task)["status"] == "declined"
    d.start(task, status=403)
    d.f.sql("update task set purpose = 'chat' where task_id = %s", task)
    with d.tx() as conn:
        from session_svc.features.evaluation import ensure_feature_catalog

        ensure_feature_catalog(conn)
    d.f.sql("update feature_flag set default_enabled = false where feature_key = 'platform_tools'")
    try:
        assert d.gate(task)["status"] == "blocked"
        d.start(task, status=403)
    finally:
        d.f.sql("update feature_flag set default_enabled = true where feature_key = 'platform_tools'")
    d.start(task)
    body = {"task_id": task, "tool": TOOL, "args_digest": "x", "summary": {}}
    assert d.s.post("/v1/approvals", json=body).status_code == 400, "no way around the check"
    d.done(task)


def test_the_person_first_and_then_only_the_role(d, senior):
    senior.give("dan")
    senior.give("ivy")
    senior.give("lee")
    senior.give("joe", senior.other)
    senior.rule()
    task = d.run(senior.room)
    gate = d.gate(task, brief="Leopard terms")
    aid = gate["approval_id"]
    assert [(s["role"], s.get("role_name")) for s in gate["stages"]] == [
        ("requester", None),
        ("access_role", senior.name),
    ]
    assert aid not in d.inbox("lee") and d.read(aid, "lee").status_code == 403, (
        "not before the person has confirmed"
    )
    d.decide(aid, "lee", status=403)
    assert d.decide(aid)["status"] == "pending"
    d.start(task, brief="Leopard terms", status=403)
    for who in ("ivy", "kim", "joe", "dan"):
        assert aid not in d.inbox(who), who
        d.decide(aid, who, status=403)
    for who in ("kim", "joe", "dan"):
        assert d.read(aid, who).status_code == 403, who
    assert d.cards(senior.room, "kim")[-1]["waiting_for"] == f"somebody with the role {senior.name}"
    assert aid in d.inbox("lee")
    assert ok(d.read(aid, "lee"))["summary"]["confirm"]["text"] == "Leopard terms"
    seen = next(
        a
        for a in ok(d.s.get("/v1/inbox", params={"principal_id": d.id("lee")}))["approvals"]
        if a["approval_id"] == aid
    )
    listed = next(
        a
        for a in ok(d.s.get("/v1/approvals", params={"principal_id": d.id("lee")}))
        if a["approval_id"] == aid
    )
    assert seen["space_name"] is None and listed["space_name"] is None, "Lee isn't in the room"
    with d.tx() as conn:
        assert aid in str(brief_lines(conn, d.id("lee"), only=("waiting",)))
    assert d.decide(aid, "lee")["status"] == "approved"
    assert d.read(aid, "lee").status_code == 200
    d.start(task, brief="Leopard terms")
    d.done(task)


def test_told_at_once_when_nobody_can_approve(d, senior):
    senior.rule()
    task = d.run(senior.room)
    out = d.gate(task)
    assert (
        out["status"] == "declined" and senior.name in out["reason"] and "Nothing was done" in out["reason"]
    )
    assert (
        d.f.sql("select 1 from approval where task_id = %s", task) == [] and d.cards(senior.room, "ivy") == []
    )
    senior.give("ivy")
    assert d.gate(task)["status"] == "declined", "never their own"
    senior.give("joe", "*")
    assert d.gate(task, call="ok")["status"] == "approval_required"
    ok(
        d.s.post(
            f"/v1/tasks/{task}/reads",
            json={"server": "docs", "items": [{"label_id": d.label, "object_ref": "doc1"}]},
        )
    )
    assert d.gate(task, call="c3")["status"] == "declined"
    senior.give("kim")
    aid = d.gate(task, call="c3")["approval_id"]
    d.decide(aid)
    d.decide(aid, "joe", status=403)
    d.f.sql("delete from principal_role where role = %s and principal_id = %s", senior.role, d.id("kim"))
    d.decide(aid, "kim", status=403)
    late = d.gate(task, call="c4")
    assert late["status"] == "declined"
    d.done(task)


def test_the_role_may_go_away_between_the_two_steps(d, senior):
    senior.give("lee")
    senior.rule()
    task = d.run(senior.room)
    aid = d.gate(task)["approval_id"]
    d.f.sql("delete from principal_role where role = %s", senior.role)
    assert "Nothing was done" in d.decide(aid, status=409)["detail"]
    assert ok(d.read(aid, "ivy"))["current_stage"] == 0
    d.decide(aid, allow=False)
    d.done(task)


def test_a_run_without_a_person_needs_a_role_holder_who_may_authorize_actions(d, senior):
    from session_svc.approvals.confirmations import new_stages
    from session_svc.approvals.stages import can_decide_approval_stage
    from session_svc.approvals.who_decides import nobody_for

    senior.give("lee")
    d.f.sql("update principal set can_act = false where principal_id = %s", d.id("lee"))
    bot = d.f.principal(f"bot{senior.role}", "Desk bot", groups=[d.group])
    d.f.sql("update principal set is_service = true, can_act = false where principal_id = %s", bot)
    d.f.sql(
        "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1)", senior.room, bot
    )
    tid = d.run(senior.room)
    d.f.sql("update task set requested_by = %s where task_id = %s", bot, tid)
    try:
        with d.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (tid,)).fetchone()
            role = {"role": "access_role", "role_id": senior.role, "division_id": senior.div}

            def nobody(*stages, authorized_by=None):
                asked = {
                    "stages": new_stages(conn, list(stages)),
                    "approver": bot,
                    "authorized_by": authorized_by,
                }
                return nobody_for(conn, asked, task=task)

            assert senior.name in nobody(role) and senior.name in nobody({"role": "compliance"}, role)
            assert (
                nobody(role, authorized_by=d.id("ivy")) is None
                and nobody({"role": "space_member"}, role) is None
            )
            asked = {"task_id": tid, "approver": bot, "stages": new_stages(conn, [role]), "current_stage": 0}
            assert not can_decide_approval_stage(conn, asked, d.id("lee"))[0]
            assert can_decide_approval_stage(conn, {**asked, "authorized_by": d.id("ivy")}, d.id("lee"))[0]
            conn.execute("update principal set can_act = true where principal_id = %s", (d.id("lee"),))
            assert nobody(role) is None
    finally:
        d.f.sql("update principal set can_act = true where principal_id = %s", d.id("lee"))
        d.done(tid)


def test_two_roles_need_two_people(d, senior):
    second = f"{senior.role}_b"
    d.f.sql("insert into access_role (role_id, name) values (%s, %s)", second, f"Second {second}")
    d.f.sql(
        "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, '*', 'system')",
        d.id("lee"),
        second,
    )
    senior.give("lee")
    senior.rule(
        stages=[{"role": "access_role", "role_id": senior.role}, {"role": "access_role", "role_id": second}]
    )
    task = d.run(senior.room)
    assert "more people" in d.gate(task)["reason"]
    senior.give("joe")
    aid = d.gate(task)["approval_id"]
    d.decide(aid)
    d.decide(aid, "joe")
    d.decide(aid, "joe", status=403)
    assert d.decide(aid, "lee")["status"] == "approved"
    d.done(task)


def test_a_role_rule_on_any_other_tool_also_asks_the_person_first(d, senior):
    senior.give("lee")
    senior.rule("actions.email_send")
    task = d.run(senior.room)
    mail = {
        "task_id": task,
        "tool": "actions.email_send",
        "args": {"to": [d.id("kim")], "subject": "s", "body": "b"},
    }
    out = ok(d.s.post("/v1/tasks/check-tool-approval", json=mail))
    assert [s["role"] for s in out["stages"]] == ["requester", "access_role"]
    d.decide(out["approval_id"])
    row = d.decide(out["approval_id"], "lee")
    assert row["status"] == "approved" and row["authorized_by"] == d.id("ivy")
    d.done(task)


def test_rules_name_a_role_that_exists_and_keep_it(d, senior):
    senior.rule(stages=[{"role": "access_role"}], status=400)
    senior.rule(stages=[{"role": "access_role", "role_id": "nope"}], status=404)
    senior.rule(
        stages=[{"role": "access_role", "role_id": senior.role, "division_id": senior.other}], status=403
    )
    made = senior.rule()
    d.f.principal("sue", "Sue Admin")
    d.f.role(d.id("sue"), "super_admin")
    gone = lambda: d.s.delete(f"/v1/access/roles/{senior.role}", params={"actor": d.id("sue")})
    assert gone().status_code == 409
    assert d.s.get("/v1/approval-policies/roles", params={"viewer": d.id("joe")}).status_code == 403
    senior.give("lee")
    listed = {
        r["role_id"]: r for r in ok(d.s.get("/v1/approval-policies/roles", params={"viewer": d.id("sue")}))
    }
    assert listed[senior.role]["holders"] == {senior.div: 1} and "division_admin" in listed
    ok(d.s.delete(f"/v1/approval-policies/{made['policy_id']}", params={"actor": d.id("sue")}))
    assert gone().status_code == 200
