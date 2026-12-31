"""Skills and workflows that an agent saves for a person: theirs alone, turned off, and never a way around who may read
what they were written from."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.conftest import ok
from tests.platform_tools.making.helpers import Maker

DRAFT = "conclave.save_draft"
SKILL = {
    "kind": "skill",
    "name": "Covenant check",
    "instructions": "Check {{loan}}",
    "inputs": [{"name": "loan"}],
}
FLOW = {
    "kind": "workflow",
    "name": "Weekly review",
    "instructions": "Sum up the week",
    "schedule": "0 8 * * 1",
    "timezone": "Europe/Amsterdam",
}


class Drafts(Maker):
    def save(self, task: str, args: dict, call: str = "c1", status: int = 200) -> dict:
        return self.make(task, DRAFT, args, call, status)

    def skills(self, who: str = "ivy") -> dict[str, dict]:
        rows = ok(self.s.get("/v1/skills", params={"viewer": self.id(who), "include_disabled": True}))
        return {r["skill_id"]: r for r in rows}

    def workflows(self, who: str = "ivy") -> dict[str, dict]:
        return {r["workflow_id"]: r for r in ok(self.s.get("/v1/workflows", params={"viewer": self.id(who)}))}

    def saved(self, task: str, args: dict, call: str = "c1") -> dict:
        made = item(self.save(task, args, call))
        return (self.skills() if args["kind"] == "skill" else self.workflows())[made]

    @property
    def name(self) -> str:
        return self.f.sql("select display_name from principal where principal_id = %s", self.id("ivy"))[0][
            "display_name"
        ]

    def turn_on(self, kind: str, item: str) -> None:
        ok(self.s.patch(f"/v1/{kind}s/{item}", json={"actor": self.id("ivy"), "enabled": True}))

    def groups(self) -> list[dict]:
        return self.f.sql("select group_id from principal_group where principal_id = %s", self.id("ivy"))

    def run_workflow(self, item: str, status: int = 200) -> dict:
        return ok(self.s.post(f"/v1/workflows/{item}/run", json={"actor": self.id("ivy")}), status)

    def launched(self, run: dict) -> str:
        return next(
            c["task_id"]
            for c in ok(self.s.post("/v1/launches/claim", json={"limit": 20}))
            if c["launch_id"] == run["launch_id"]
        )

    def labels(self, task: str) -> set[int]:
        return {
            r["label_id"] for r in self.f.sql("select label_id from read_log where root_task_id = %s", task)
        }


def item(made: dict) -> str:
    return made["link"].rpartition("/")[2]


@pytest.fixture(scope="module")
def m(apps):
    desk = Drafts(apps)
    yield desk
    desk.f.sql("delete from skill where owner_id = %s", desk.id("ivy"))
    desk.f.sql("delete from workflow_agent where owner_principal_id = %s", desk.id("ivy"))


def test_a_skill_is_saved_turned_off_for_nobody_else(m):
    task = m.run()
    assert m.ask(task, DRAFT, SKILL)["status"] == "ok", "nobody is asked"
    made = m.save(task, SKILL)
    assert made["title"] == "Covenant check" and "turned off" in made["note"]
    assert m.save(task, SKILL) == made, "the same call again makes nothing new"
    sk = m.skills()[item(made)]
    assert (sk["scope"], sk["owner_id"], sk["enabled"], sk["agent_made_for"]) == (
        "personal",
        m.id("ivy"),
        False,
        m.name,
    )
    assert [(p["name"], p["required"]) for p in sk["parameters"]] == [("loan", True)]
    assert item(made) not in m.skills("joe")
    off = m.s.post(f"/v1/skills/{item(made)}/render", json={"viewer": m.id("ivy"), "values": {"loan": "A"}})
    assert off.status_code == 404
    m.turn_on("skill", item(made))
    ok(m.s.post(f"/v1/skills/{item(made)}/render", json={"viewer": m.id("ivy"), "values": {"loan": "A"}}))
    logged = m.f.sql("select record from audit_event where record_id = %s and op ilike 'insert'", item(made))
    assert logged and f"{m.id('ivy')} (through an agent)" in json.dumps(logged[0]["record"])
    m.done(task)


def test_a_workflow_is_saved_turned_off_and_its_schedule_does_nothing(m):
    task = m.run()
    made = m.save(task, FLOW)
    wf = m.workflows()[item(made)]
    assert (wf["scope"], wf["owner_principal_id"], wf["enabled"], wf["agent_made_for"]) == (
        "user",
        m.id("ivy"),
        False,
        m.name,
    )
    assert [(t["kind"], t["cron_expr"], t["timezone"]) for t in wf["triggers"]] == [
        ("cron", "0 8 * * 1", "Europe/Amsterdam")
    ]
    assert item(made) not in m.workflows("joe")
    m.f.sql(
        "update workflow_trigger set next_run_at = now() - interval '1 minute' where workflow_id = %s",
        item(made),
    )
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus

    with m.tx() as conn:
        dispatch_event_bus(conn)
    assert m.f.sql("select 1 from workflow_run where workflow_id = %s", item(made)) == []
    m.done(task)


def test_a_draft_that_is_edited_is_still_a_draft_until_it_is_turned_on(m):
    task = m.run()
    flow = item(m.save(task, FLOW))
    m.done(task)
    ivy = m.id("ivy")

    def patch(who: str, status: int = 200, **change) -> dict:
        return ok(m.s.patch(f"/v1/workflows/{flow}", json={"actor": m.id(who), **change}), status)

    schedule = m.workflows()[flow]["triggers"]
    assert m.workflows()[flow]["can_manage"] is True
    patch("joe", 403, instructions="Something else")
    edited = patch("ivy", instructions="Read the rent roll")
    assert (edited["instructions"], edited["version"], edited["enabled"]) == ("Read the rent roll", 1, False)
    assert m.workflows()[flow]["triggers"] == schedule
    assert patch("ivy", enabled=True)["version"] == 2
    assert patch("ivy", enabled=False)["version"] == 3
    assert patch("ivy", name="Another name")["version"] == 4
    own = ok(m.s.post("/v1/workflows", json={"actor": ivy, "name": "By hand", "enabled": False}))
    assert (
        ok(m.s.patch(f"/v1/workflows/{own['workflow_id']}", json={"actor": ivy, "name": "By me"}))["version"]
        == 2
    )


def test_each_run_gets_a_new_session_named_after_the_workflow(m):
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus

    task = m.run()
    flow = item(m.save(task, FLOW))
    m.done(task)
    m.turn_on("workflow", flow)
    wf = m.workflows()[flow]
    home = wf["space_id"]

    def space(space_id: str) -> dict:
        return m.f.sql("select * from space where space_id = %s", space_id)[0]

    def on_schedule() -> dict:
        m.f.sql(
            "update workflow_trigger set next_run_at = now() - interval '1 minute' where workflow_id = %s",
            flow,
        )
        with m.tx() as conn:
            dispatch_event_bus(conn)
        return m.f.sql(
            "select * from workflow_run where workflow_id = %s and trigger_kind = 'cron' order by started_at desc",
            flow,
        )[0]

    m.f.sql("update space set archived_at = now() where space_id = %s", home)
    ran = []
    try:
        for start in (lambda: m.run_workflow(flow), lambda: m.run_workflow(flow), on_schedule):
            run = start()
            task = m.launched(run)
            assert (
                m.f.sql("select space_id from task where task_id = %s", task)[0]["space_id"]
                == run["space_id"]
            )
            m.done(task)
            m.f.sql("update workflow_run set status = 'done' where run_id = %s", run["run_id"])
            ran.append(space(run["space_id"]))
        assert len({home, *(r["space_id"] for r in ran)}) == 4 and len({r["name"] for r in ran[:2]}) == 2
        for new in ran:
            assert (new["kind"], new["created_by"], new["archived_at"]) == ("personal", m.id("ivy"), None)
            assert new["name"].startswith(f"{wf['name']} · ")
            assert m.f.sql("select principal_id from space_member where space_id = %s", new["space_id"]) == [
                {"principal_id": m.id("ivy")}
            ]
        assert space(home)["archived_at"] is not None
        ok(m.s.patch(f"/v1/workflows/{flow}", json={"actor": m.id("ivy"), "output_mode": "digest"}))
        run = m.run_workflow(flow)
        assert run["space_id"] == home and space(home)["archived_at"] is None
        m.done(m.launched(run))
    finally:
        m.f.sql("update space set archived_at = null where space_id = %s", home)


def test_another_workflow_of_theirs_still_hears_that_a_run_finished(m):
    from session_svc.automation.event_bus.dispatching import _pass_over_events, dispatch_event_bus

    ivy = m.id("ivy")
    make = lambda name, triggers: ok(
        m.s.post(
            "/v1/workflows", json={"actor": ivy, "name": name, "instructions": "Go", "triggers": triggers}
        )
    )["workflow_id"]
    first = make("First", [])
    second = make("Second", [{"kind": "event", "event_pattern": "workflow.completed"}])
    task = m.launched(m.run_workflow(first))
    with m.tx() as conn:
        _pass_over_events(conn)
    ok(
        m.s.post(
            f"/v1/tasks/{task}/deliver",
            json={"author": "agent:lead", "body": {"text": "All fine"}, "label_ids": []},
        )
    )
    with m.tx() as conn:
        dispatch_event_bus(conn)
        conn.execute("update workflow_trigger set batch_due_at = now() where batch_due_at is not null")
        dispatch_event_bus(conn)
    (heard,) = m.f.sql("select status, space_id, launch_id from workflow_run where workflow_id = %s", second)
    assert (heard["status"], heard["space_id"]) == ("queued", m.workflows()[second]["space_id"])
    m.f.sql("update workflow_agent set enabled = false where workflow_id = any(%s)", [first, second])
    m.f.sql("update agent_launch set status = 'cancelled' where launch_id = %s", heard["launch_id"])


def test_a_persons_own_workflow_finds_what_they_could_find(m):
    seen = m.say("The capybara rent roll changed")
    m.say("capybara behind a wall", "kim", m.make_room("Kim capybara", "kim"))
    flow = ok(
        m.s.post("/v1/workflows", json={"actor": m.id("ivy"), "name": "Capybara watch", "instructions": "Go"})
    )["workflow_id"]
    run = m.run_workflow(flow)
    task = m.launched(run)

    m.f.sql("update task set scope = scope || array['conclave.*'] where task_id = %s", task)

    def find(status: int = 200) -> dict:
        return ok(m.s.post(f"/v1/tasks/{task}/conclave/find-work", json={"query": "capybara"}), status)

    assert [i["id"] for i in find()["items"]] == [seen]
    assert m.f.sql("select 1 from read_log where task_id = %s and server = 'conclave'", task)
    assert "conversation" in ok(m.s.post(f"/v1/tasks/{task}/conclave/needs-me", json={}), 403)["detail"]
    assert "conversation" in m.make(task, DRAFT, SKILL, "c1", 403)["detail"]
    for change, back, row in (
        (
            "update workflow_run set untrusted_trigger = true where run_id = %s",
            "update workflow_run set untrusted_trigger = false where run_id = %s",
            run["run_id"],
        ),
        (
            "update workflow_agent set scope = 'space' where workflow_id = %s",
            "update workflow_agent set scope = 'user' where workflow_id = %s",
            flow,
        ),
        (
            f"insert into space_member values (%s, '{m.id('joe')}', 1)",
            f"delete from space_member where space_id = %s and principal_id = '{m.id('joe')}'",
            run["space_id"],
        ),
    ):
        m.f.sql(change, row)
        find(403)
        m.f.sql(back, row)
    assert len(find()["items"]) == 1
    m.done(task)


def test_nothing_the_agent_sends_changes_whose_it_is_or_turns_it_on(m):
    task = m.run()
    tricks = {
        "enabled": True,
        "scope": "global",
        "actor": m.id("kim"),
        "owner_id": m.id("kim"),
        "slug": "ic-memo",
        "write_policy": "auto_internal",
    }
    sk = m.saved(task, {**SKILL, **tricks})
    assert (sk["scope"], sk["owner_id"], sk["enabled"]) == ("personal", m.id("ivy"), False) and sk[
        "slug"
    ] != "ic-memo"
    wf = m.saved(task, {**FLOW, **tricks}, "c2")
    assert (wf["scope"], wf["enabled"], wf["write_policy"]) == ("user", False, "propose_writes")
    m.done(task)


def test_it_never_takes_the_place_of_another_skill(m):
    """A personal skill goes before a company-wide one with the same slash command."""
    m.f.sql(
        """insert into skill (skill_id, slug, scope, name, instructions, created_by)
           values (%s, 'house-memo', 'global', 'House memo', 'x', 'system')""",
        f"skl_{m.role}",
    )
    task = m.run()
    slugs = [m.saved(task, {**SKILL, "name": "House memo"}, c)["slug"] for c in ("c1", "c2")]
    assert slugs == ["house-memo-2", "house-memo-3"]
    m.f.sql("delete from skill where skill_id = %s", f"skl_{m.role}")
    m.done(task)


def test_what_makes_no_sense_is_refused_with_the_reason(m):
    task = m.run()
    for args, why in (
        ({**SKILL, "inputs": []}, "loan"),
        ({**SKILL, "schedule": "0 8 * * 1"}, "only a workflow"),
        ({**FLOW, "inputs": [{"name": "loan"}]}, "only a skill"),
        ({**FLOW, "schedule": ""}, "needs a schedule"),
        ({**FLOW, "schedule": "every monday"}, "cron"),
        ({**FLOW, "timezone": "Mars/Base"}, "zone"),
    ):
        r = m.s.post(f"/v1/tasks/{task}/conclave/save-draft", json={**args, "call_id": "c1"})
        assert r.status_code in (400, 422) and why in r.json()["detail"].lower(), (args, r.text)
    for n in range(3):
        m.save(task, SKILL, f"n{n}")
    m.save(task, SKILL, "n3", status=429)
    m.save(task, SKILL, "n2")
    m.done(task)


def test_only_for_somebody_in_a_conversation_and_only_while_it_is_on(m):
    task = m.run()
    child = ok(
        m.s.post(
            "/v1/tasks",
            json={
                "space_id": m.mine,
                "requested_by": m.id("ivy"),
                "agent_role": m.maker,
                "parent_task_id": task,
            },
        )
    )
    m.save(child["task_id"], SKILL, status=403)
    for feature, args in (("platform_tools", SKILL), ("skills", SKILL), ("workflows", FLOW)):
        with m.off(feature, m.mine):
            m.save(task, args, feature, status=403)
    m.done(child["task_id"], task)


def test_in_a_shared_room_the_agent_is_not_given_its_name(m):
    task = m.run(m.shared)
    made = m.save(task, SKILL)
    assert "title" not in made and "Others read this room" in made["note"] and "turned off" in made["note"]
    m.done(task)


def test_a_run_that_starts_from_it_has_read_what_it_was_written_from(m):
    task = m.run()
    m.read_run(task)
    skill, flow = item(m.save(task, SKILL)), item(m.save(task, FLOW, "c2"))
    m.done(task)
    m.turn_on("skill", skill)
    m.turn_on("workflow", flow)
    run = m.f.task(m.mine, m.id("ivy"), role="lead")["task_id"]
    m.f.sql("update task set scope = array['skills.load'] where task_id = %s", run)
    ok(m.s.post(f"/v1/tasks/{run}/skills/load", json={"skill_id": skill}))
    assert m.label in m.labels(run)
    m.done(run)
    labels = ok(
        m.s.post(f"/v1/skills/{skill}/render", json={"viewer": m.id("ivy"), "values": {"loan": "A"}})
    )["label_ids"]
    body = {
        "space_id": m.mine,
        "requested_by": m.id("ivy"),
        "agent_role": m.maker,
        "source_taint_label_ids": labels,
    }
    run = ok(m.s.post("/v1/tasks", json=body))["task_id"]
    assert m.label in m.labels(run)
    m.done(run)
    ok(m.s.post("/v1/tasks", json={**body, "space_id": m.shared}), 403)
    run = m.launched(m.run_workflow(flow))
    assert m.label in m.labels(run)
    m.done(run)


def test_later_runs_are_not_told_what_its_name_or_description_says(m):
    """The list of skills goes to every run without being logged, so nothing in it may come from what an agent had read."""
    task = m.run()
    plain = item(m.save(task, {**SKILL, "name": "Plain steps"}))
    m.read_run(task)
    secret = item(
        m.save(task, {**SKILL, "name": "Falcon bid", "description": "Falcon bids 12.50 a share"}, "c2")
    )
    m.done(task)
    for sk in (plain, secret):
        m.turn_on("skill", sk)
    run = m.f.task(m.mine, m.id("ivy"), role="lead")["task_id"]
    m.f.sql("update task set scope = array['skills.load'] where task_id = %s", run)
    listed = {s["skill_id"] for s in ok(m.s.get(f"/v1/tasks/{run}/skills"))}
    assert plain in listed and secret not in listed and m.label not in m.labels(run)
    m.done(run)


def test_the_request_that_holds_its_text_is_as_restricted_as_the_skill(m):
    task = m.run()
    m.read_run(task)
    skill = item(m.save(task, SKILL))
    m.done(task)
    m.turn_on("skill", skill)
    run = m.run()
    body = {
        "author": m.id("ivy"),
        "kind": "task",
        "task_id": run,
        "body": {"prompt": "/covenant-check", "rendered_prompt": "Falcon", "skill_id": skill},
    }
    assert m.label in ok(m.s.post(f"/v1/spaces/{m.mine}/messages", json=body))["label_ids"]
    assert m.f.sql(
        "select 1 from read_log where task_id = %s and server = 'skills' and object_ref = %s", run, skill
    )
    m.done(run)


def test_where_a_rule_asks_for_an_approval_the_room_does_not_see_the_draft(m):
    task = m.run(m.shared)
    for role in ("peer", "space_member"):
        with m.rule("conclave.*", {"role": role}, room=m.shared):
            out = m.ask(task, DRAFT, FLOW, role)
            assert out["status"] == "declined" and "isn't about this room" in out["reason"]
    with m.rule("conclave.*", m.give("kim")):
        aid = m.ask(task, DRAFT, FLOW)["approval_id"]
        seen = json.dumps(m.cards(m.shared, "joe"))
        assert aid in seen and "Weekly" not in seen and "Sum up" not in seen
        m.save(task, FLOW, status=403)
        m.decide(aid)
        m.save(task, FLOW, status=403)
        card = m.card(aid, "kim")
        assert card["text"] == "Sum up the week" and card["Schedule"] == "0 8 * * 1 (Europe/Amsterdam)"
        assert m.decide(aid, "kim")["status"] == "approved"
        m.save(task, FLOW)
    m.done(task)


def test_two_saved_at_the_same_time_get_a_slash_command_each(m):
    tasks = [m.run() for _ in range(4)]
    with ThreadPoolExecutor(4) as pool:
        made = list(pool.map(lambda t: item(m.save(t, {**SKILL, "name": "Race me"})), tasks))
    have = m.skills()
    assert {have[i]["slug"] for i in made} == {"race-me", "race-me-2", "race-me-3", "race-me-4"}
    m.done(*tasks)


def test_who_may_no_longer_read_the_source_no_longer_has_the_draft(m):
    task = m.run()
    m.read_run(task)
    skill, flow = item(m.save(task, SKILL)), item(m.save(task, FLOW, "c2"))
    m.done(task)
    m.turn_on("skill", skill)
    m.turn_on("workflow", flow)
    ivy, had = m.id("ivy"), [g["group_id"] for g in m.groups()]

    def membership(op: str) -> None:
        for g in had:
            ok(m.s.post("/v1/entitlements/events", json={"principal_id": ivy, "group_id": g, "op": op}))

    membership("remove")
    try:
        assert skill not in m.skills() and flow not in m.workflows()
        assert (
            m.s.post(f"/v1/skills/{skill}/render", json={"viewer": ivy, "values": {"loan": "A"}}).status_code
            == 404
        )
        for path, item_id, codes in (("skills", skill, (404,)), ("workflows", flow, (403, 404))):
            ok(m.s.patch(f"/v1/{path}/{item_id}", json={"actor": ivy, "name": "Mine now"}), codes)
            ok(m.s.delete(f"/v1/{path}/{item_id}", params={"actor": ivy}), codes)
        for part in ("runs", "state"):
            ok(m.s.get(f"/v1/workflows/{flow}/{part}", params={"viewer": ivy}), (403, 404))
        m.run_workflow(flow, 404)
        run = m.f.task(m.mine, ivy, role="lead")["task_id"]
        m.f.sql("update task set scope = array['skills.load'] where task_id = %s", run)
        ok(m.s.post(f"/v1/tasks/{run}/skills/load", json={"skill_id": skill}), 404)
        m.done(run)
        from session_svc.automation.event_bus.dispatching import dispatch_event_bus

        m.f.sql(
            "update workflow_trigger set next_run_at = now() - interval '1 minute' where workflow_id = %s",
            flow,
        )
        with m.tx() as conn:
            dispatch_event_bus(conn)
        ran = m.f.sql("select status, error, task_id from workflow_run where workflow_id = %s", flow)
        assert [r["status"] for r in ran] == ["failed"] and "no longer see" in ran[0]["error"]
        task = m.run()
        m.read_run(task)
        assert "can't keep" in m.save(task, SKILL, "c9", status=403)["detail"]
        m.done(task)
    finally:
        membership("add")
    assert skill in m.skills() and flow in m.workflows()
