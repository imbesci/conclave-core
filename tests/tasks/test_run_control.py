"""Whoever runs the platform sees every run and can stop one, without being let into any room by it."""

from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


class Desk:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps)
        self.s, self.sql = self.f.s, self.f.sql
        self.f.group("open")
        for name in ("ada", "kit", "pat", "ola"):
            self.f.principal(name, name.title(), barrier="public", groups=[self.f.uid("open")])
        self.ada, self.kit, self.pat, self.ola = (self.f.uid(n) for n in ("ada", "kit", "pat", "ola"))
        ok(self.s.post("/v1/roles", json={"principal_id": self.pat, "role": "platform_admin"}))
        role = f"role_{self.f.tag}"
        self.sql(
            "insert into access_role (role_id, name, permissions) values (%s, %s, %s)",
            role,
            role,
            ["runs.manage", "oversight.read"],
        )
        self.sql(
            "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, '*', 'test')",
            self.ola,
            role,
        )
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={
                    "role": "lead",
                    "version": -1,
                    "tools": ["docs.search", "agents.delegate"],
                    "model": "m",
                },
            )
        )
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={"role": "subagent", "version": -1, "tools": ["*"], "model": "m"},
            )
        )

    def run(self, room: str, prompt: str = "Price Falcon", who: str | None = None) -> str:
        who = who or self.ada
        task = ok(
            self.s.post(
                "/v1/tasks",
                json={"space_id": room, "requested_by": who, "agent_role": "lead", "can_ask": True},
            )
        )["task_id"]
        body = {
            "author": who,
            "kind": "task",
            "body": {"prompt": prompt, "model_id": "lab/one"},
            "task_id": task,
        }
        ok(self.s.post(f"/v1/spaces/{room}/messages", json=body))
        return task

    def seen(self, who: str, task: str) -> dict | None:
        got = ok(self.s.get("/v1/admin/runs", params={"viewer": who}))
        assert got["now"]
        return next((r for r in got["runs"] if r["task_id"] == task), None)

    def stop(self, who: str, task: str, reason: str = ""):
        return self.s.post(f"/v1/admin/runs/{task}/stop", json={"actor": who, "reason": reason})


@pytest.fixture
def d(apps):
    desk = Desk(apps)
    yield desk
    desk.sql(
        "update task set status = 'cancelled' where status = 'running' and requested_by like %s",
        f"%_{desk.f.tag}",
    )


def test_only_who_may_manage_runs_sees_or_stops_them(d):
    task = d.run(d.f.space(d.ada, [d.ada, d.kit]))
    for who in (d.ada, d.kit):
        assert d.s.get("/v1/admin/runs", params={"viewer": who}).status_code == 403
        assert d.stop(who, task).status_code == 403
    assert d.sql("select status from task where task_id = %s", task)[0]["status"] == "running"


def test_a_private_rooms_prompt_and_name_stay_in_the_room(d):
    task = d.run(d.f.space(d.ada, [d.ada, d.kit], name="Project Falcon"))
    r = d.seen(d.pat, task)
    assert (r["requested_by_name"], r["space_kind"], r["model_id"], r["can_open"]) == (
        "Ada",
        "private",
        "lab/one",
        False,
    )
    assert r["prompt"] is None and r["space_name"] is None
    assert "Falcon" not in str(r)
    assert "Falcon" not in str(d.seen(d.ola, task))


def test_the_prompt_shows_where_the_admin_could_read_it_anyway(d):
    room = d.f.space(d.ada, [d.ada, d.pat], name="Desk")
    r = d.seen(d.pat, d.run(room, "Price\n  the   bond"))
    assert (r["can_open"], r["prompt"], r["space_name"]) == (True, "Price the bond", "Desk")
    division = d.f.space(d.ada, name="Credit", kind="division", admission=[[d.f.uid("open")]])
    task = d.run(division)
    r = d.seen(d.pat, task)
    assert (r["can_open"], r["prompt"], r["space_name"]) == (False, None, None), (
        "running the platform isn't oversight"
    )
    r = d.seen(d.ola, task)
    assert (r["can_open"], r["prompt"], r["space_name"]) == (False, "Price Falcon", "Credit"), (
        "its page is for members"
    )


def test_a_member_doesnt_see_a_prompt_with_labels_they_cant_read(d):
    d.f.group("deal")
    room = d.f.space(d.ada, name="Mixed", kind="division", admission=[[d.f.uid("open")]])
    ok(d.s.post(f"/v1/spaces/{room}/members", json={"principal_id": d.pat, "added_by": d.ada}))
    task = d.run(room)
    assert d.seen(d.pat, task)["prompt"] == "Price Falcon"
    d.sql("update message set label_ids = %s where task_id = %s", [d.f.label(all_of=[d.f.uid("deal")])], task)
    assert d.seen(d.pat, task)["prompt"] is None


def test_someone_who_joined_later_doesnt_see_what_was_asked_before(d):
    room = d.f.space(d.ada, [d.ada], name="Desk")
    early = d.run(room)
    ok(d.s.post(f"/v1/spaces/{room}/members", json={"principal_id": d.pat, "added_by": d.ada}))
    r = d.seen(d.pat, early)
    assert (r["can_open"], r["prompt"], r["space_name"]) == (False, None, "Desk")
    assert d.seen(d.pat, d.run(room))["prompt"] == "Price Falcon"


def test_a_prompt_in_a_thread_they_cant_read_stays_hidden(d):
    d.f.group("deal")
    room = d.f.space(d.ada, name="Threads", kind="division", admission=[[d.f.uid("open")]])
    ok(d.s.post(f"/v1/spaces/{room}/members", json={"principal_id": d.pat, "added_by": d.ada}))
    ask = {"author": d.ada, "kind": "chat", "body": {"text": "Start"}}
    root = ok(d.s.post(f"/v1/spaces/{room}/messages", json=ask))["message_id"]
    task = d.run(room)
    d.sql("update task set thread_root_id = %s where task_id = %s", root, task)
    assert d.seen(d.pat, task)["prompt"] == "Price Falcon"
    d.sql(
        "update message set label_ids = %s where message_id = %s", [d.f.label(all_of=[d.f.uid("deal")])], root
    )
    r = d.seen(d.pat, task)
    assert (r["can_open"], r["prompt"]) == (False, None)


def test_the_agents_can_ask_which_runs_were_stopped(d):
    room = d.f.space(d.ada, [d.ada])
    on, off = d.run(room), d.run(room)
    ok(d.s.post(f"/v1/tasks/{off}/status", json={"status": "cancelled"}))
    d.sql("update task set ended_at = now() - interval '1 minute' where task_id = %s", off)
    got = ok(d.s.post("/v1/tasks/stopped", json={"task_ids": [on, off, "t_unknown"]}))["stopped"]
    assert list(got) == [off] and 55 < got[off] < 120


def test_it_says_what_a_run_waits_for(d):
    task = d.run(d.f.space(d.ada, [d.ada]))
    assert (d.seen(d.pat, task)["waits_for_approval"], d.seen(d.pat, task)["waits_for_answer"]) == (
        False,
        False,
    )
    child = ok(
        d.s.post("/v1/tasks", json={"parent_task_id": task, "agent_role": "subagent", "title": "Secret part"})
    )["task_id"]
    ok(
        d.s.post(
            "/v1/approvals",
            json={"task_id": child, "tool": "actions.email_send", "args_digest": "x", "summary": {}},
        )
    )
    q = {"kind": "yes_no", "question": "Send it?", "why": "w"}
    ok(d.s.post(f"/v1/tasks/{task}/questions", json={"call_id": "1", "workflow_id": "w", "question": q}))
    r = d.seen(d.pat, task)
    assert (r["waits_for_approval"], r["waits_for_answer"], r["subagents"]) == (True, True, 1)
    assert "Secret part" not in str(r) and "Send it?" not in str(r)
    assert d.seen(d.pat, child) is None, "subagents are part of their run"


def test_stopping_ends_all_of_the_run_and_says_who_did_it(d):
    room = d.f.space(d.ada, [d.ada, d.kit])
    task = d.run(room)
    child = ok(d.s.post("/v1/tasks", json={"parent_task_id": task, "agent_role": "subagent"}))["task_id"]
    ok(
        d.s.post(
            "/v1/approvals",
            json={"task_id": child, "tool": "actions.email_send", "args_digest": "x", "summary": {}},
        )
    )
    assert d.stop(d.pat, child).status_code == 404
    ok(d.stop(d.pat, task, " It hangs.\n"))

    assert {r["status"] for r in d.sql("select status from task where root_task_id = %s", task)} == {
        "cancelled"
    }
    assert d.sql("select status from approval where task_id = %s", child)[0]["status"] == "cancelled"
    assert d.seen(d.pat, task) is None
    again = d.stop(d.pat, task)
    assert (again.status_code, again.json()["detail"]) == (409, "this run is already over")
    [told] = d.sql("select * from notification where kind = 'run.stopped' and space_id = %s", room)
    assert (told["principal_id"], told["title"], told["body"]) == (
        d.ada,
        "Pat stopped your agent run",
        "It hangs.",
    )
    [log] = d.sql("select record from audit_event where stream = 'run_stop' and record_id = %s", task)
    assert log["record"]["stopped_by"] == d.pat and log["record"]["reason"] == "It hangs."


def test_stopping_your_own_run_tells_nobody(d):
    room = d.f.space(d.pat, [d.pat])
    ok(d.stop(d.pat, d.run(room, who=d.pat)))
    assert not d.sql("select 1 from notification where kind = 'run.stopped' and space_id = %s", room)
