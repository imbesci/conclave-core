"""The generic subagent: it has whatever its lead has, a title people can read, and times a timeline can be drawn from."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from conftest import ok
from test_subagent_foundation import child, draft, heard, lead, status, step, stream, world  # noqa: F401


@pytest.fixture()
def generic(cf):
    ok(cf.s.post("/v1/agent-definitions", json={"role": "subagent", "version": 1, "tools": ["*"]}))
    return "subagent"


def subagent(cf, parent, **extra):
    return ok(cf.s.post("/v1/tasks", json={"agent_role": "subagent", "parent_task_id": parent, **extra}))


def when(value) -> datetime:
    at = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    assert at.tzinfo is not None
    return at


# --- What it may do ---------------------------------------------------------------------------------------------------


def test_it_has_every_tool_of_its_lead_and_nothing_else(cf, world, generic):  # noqa: F811
    root = lead(cf, world)
    assert subagent(cf, root)["scope"] == ["docs.read", "sandbox.*", "store1.search"]
    assert subagent(cf, root, allowed_tools=["store1.*", "crm.get"])["scope"] == ["store1.search"]
    assert subagent(cf, root, allowed_tools=["*"])["scope"] == subagent(cf, root)["scope"]
    assert subagent(cf, root, allowed_tools=[])["scope"] == []


def test_it_has_the_connectors_its_lead_was_given_at_run_time(cf, world, generic):  # noqa: F811
    ok(cf.s.post("/v1/agent-definitions", json={"role": "lead", "version": 1, "tools": ["store1.search", "docs.read"]}))
    cf.role(world["ann"], "platform_admin")
    server = cf.uid("erp")
    ok(cf.s.post("/v1/connectors", json={
        "actor": world["ann"], "server_id": server, "display_name": "ERP", "enabled": True,
        "url": "https://erp.example.com/mcp", "auth_type": "none", "is_public_data": True,
    }))  # fmt: skip
    try:
        from conclave_contracts import CHILD_DENIED_TOOLS

        root = cf.task(world["room"], world["ann"])
        assert f"{server}.*" in root["scope"]
        assert subagent(cf, root["task_id"])["scope"] == [t for t in root["scope"] if t not in CHILD_DENIED_TOOLS]
        assert subagent(cf, root["task_id"], allowed_tools=[f"{server}.*"])["scope"] == [f"{server}.*"]
    finally:
        ok(cf.s.delete(f"/v1/connectors/{server}", params={"actor": world["ann"]}))


def test_it_may_not_reset_or_release_a_sandbox(cf, world, generic):  # noqa: F811
    role = cf.uid("explicit")
    tools = ["sandbox.python", "sandbox.reset", "sandbox.release"]
    ok(cf.s.post("/v1/agent-definitions", json={"role": role, "version": 1, "tools": tools}))
    root = cf.task(world["room"], world["ann"], role=role)["task_id"]
    assert subagent(cf, root)["scope"] == ["sandbox.python"]
    whole = subagent(cf, lead(cf, world))["task_id"]
    assert cf.b.post("/v1/task-tokens", json={"task_id": whole, "tool": "sandbox.reset"}).status_code == 403


def test_it_can_only_be_started_by_a_lead(cf, world, generic):  # noqa: F811
    renamed = cf.uid("anything")
    ok(cf.s.post("/v1/agent-definitions", json={"role": renamed, "version": 1, "tools": ["docs.read", "*"]}))
    for role in ("subagent", renamed):
        r = cf.s.post("/v1/tasks", json={"space_id": world["room"], "requested_by": world["ann"], "agent_role": role})
        assert (r.status_code, r.json()["detail"]) == (400, "subagent tasks require a parent_task_id")
    # A definition somebody narrowed is still not one to start a run with.
    ok(cf.s.post("/v1/agent-definitions", json={"role": "subagent", "version": 2, "tools": ["docs.read"]}))
    try:
        body = {"space_id": world["room"], "requested_by": world["ann"], "agent_role": "subagent"}
        assert cf.s.post("/v1/tasks", json=body).status_code == 400
    finally:
        cf.sql("delete from agent_definition where role = 'subagent' and version = 2")
    r = cf.s.post("/v1/playbooks", json={
        "actor": "system", "slug": cf.uid("pb"), "name": "Brief", "prompt_template": "Brief me", "role": "subagent",
    })  # fmt: skip
    assert r.status_code == 400 and "subagent" in r.text


# --- What it is called ------------------------------------------------------------------------------------------------


def test_its_title_is_kept_and_shown(cf, world, generic):  # noqa: F811
    root = lead(cf, world)
    made = subagent(cf, root, title="  Build Q4 Credit Deck ")
    plain = subagent(cf, root, title="   ")
    assert (made["title"], plain["title"]) == ("Build Q4 Credit Deck", None)
    ok(cf.s.post(f"/v1/tasks/{made['task_id']}/status", json={"status": "done"}))
    got = ok(cf.s.get(f"/v1/tasks/{made['task_id']}"))
    assert got["title"] == "Build Q4 Credit Deck" and when(got["ended_at"]) >= when(got["created_at"])

    rows = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))["children"]
    assert [(r["task_id"], r["parent_task_id"], r["title"]) for r in rows] == [
        (root, None, None), (made["task_id"], root, "Build Q4 Credit Deck"), (plain["task_id"], root, None),
    ]  # fmt: skip
    nodes = ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "task_id": root}))["nodes"]
    named = {n["task_id"]: (n["title"], n["task_title"], n["role"]) for n in nodes if n["kind"] == "task"}
    assert named == {
        root: (f"{world['role']} agent (running)", None, world["role"]),
        made["task_id"]: ("Build Q4 Credit Deck (done)", "Build Q4 Credit Deck", "subagent"),
        plain["task_id"]: ("subagent agent (running)", None, "subagent"),
    }


def test_a_title_must_be_short_and_storable(cf, world, generic):  # noqa: F811
    body = {"agent_role": "subagent", "parent_task_id": lead(cf, world)}
    assert cf.s.post("/v1/tasks", json={**body, "title": "Deck\x00"}).status_code == 400
    assert cf.s.post("/v1/tasks", json={**body, "title": "x" * 121}).status_code == 422
    assert cf.s.post("/v1/tasks", json={**body, "title": "x" * 120}).status_code == 200


def test_a_title_is_only_for_those_who_may_read_what_the_run_read(cf, world, generic):  # noqa: F811
    root = lead(cf, world)
    kid = subagent(cf, root, title="Project Falcon bid")["task_id"]
    message = cf.message(world["room"], world["ann"], "hello", task_id=root)["message_id"]

    def titles(viewer):
        found = [r["title"] for r in ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": viewer}))["children"]]
        found.append(ok(cf.s.get(f"/v1/tasks/{kid}/details", params={"viewer": viewer}))["task"]["title"])
        found.append(ok(cf.s.get(f"/v1/tasks/{kid}", params={"viewer": viewer}))["title"])
        nodes = ok(cf.s.get("/v1/lineage", params={"viewer": viewer, "message_id": message}))["nodes"]
        return found + [n["title"] for n in nodes if n.get("task_id") == kid]

    shown = [None, *["Project Falcon bid"] * 3, "Project Falcon bid (running)"]
    assert titles(world["bob"]) == shown
    cf.sql("insert into read_log (task_id, root_task_id, label_id, server) values (%s, %s, %s, 'store1')", root, root, world["deal"])
    assert titles(world["ann"]) == shown
    assert titles(world["bob"]) == [None] * 4 + ["subagent agent (running)"]


# --- When it did what -------------------------------------------------------------------------------------------------


def test_the_live_answer_has_what_a_timeline_needs(cf, world, generic):  # noqa: F811
    room, root = world["room"], lead(cf, world)
    kid = subagent(cf, root, title="Build Q4 Credit Deck")["task_id"]
    lines = {"tool": "delegate.subagent"}

    def snap():
        got = draft(room, root).snapshot()
        return got, {a["step_id"]: a for a in got["activities"]}, (got["subagents"] or [None])[0]

    # In line, before there is a task for it.
    step(cf, root, "d1", "queued", title="Build Q4 Credit Deck", detail="Waiting for a slot", **lines)
    got, steps, sub = snap()
    created = cf.sql("select task_id, created_at from task where root_task_id = %s", root)
    began = {r["task_id"]: r["created_at"] for r in created}
    assert when(got["started_at"]) == began[root], "the run began when its task did, not with its first frame"
    assert steps["d1"]["title"] == "Build Q4 Credit Deck" and "started_at" not in steps["d1"] and sub is None
    queued_at = steps["d1"]["queued_at"]

    step(cf, root, "d1", child_task_id=kid, **lines)
    _, steps, sub = snap()
    d1 = steps["d1"]
    assert (d1["title"], d1["queued_at"], "ended_at" in d1) == ("Build Q4 Credit Deck", queued_at, False)
    assert (sub["title"], sub["spawned_from_step_id"], sub["queued_at"]) == ("Build Q4 Credit Deck", "d1", queued_at)
    assert when(sub["started_at"]) == began[kid] and "ended_at" not in sub and "first_step_id" not in sub

    step(cf, kid, "s1")
    step(cf, kid, "s1", "done")
    step(cf, kid, "s2", started_at="2026-01-02T03:04:05Z")
    step(cf, kid, "s2", started_at="2026-01-02T04:00:00Z")
    _, steps, now = snap()
    assert (now["first_step_id"], now["last_step_id"], now["started_at"]) == ("s1", "s2", sub["started_at"])
    assert when(steps["s1"]["started_at"]) <= when(steps["s1"]["ended_at"])
    assert when(steps["s2"]["started_at"]) == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC), "the first start stands"
    assert "ended_at" not in steps["s2"]
    step(cf, kid, "s2", "failed", ended_at="2026-01-02T03:05:05+00:00")
    assert when(snap()[1]["s2"]["ended_at"]) - when(steps["s2"]["started_at"]) == timedelta(minutes=1)

    # Back in line after an approval: it neither starts nor gets in line anew.
    step(cf, root, "d1", "queued", child_task_id=kid, **lines)
    step(cf, root, "d1", "running", child_task_id=kid, **lines)
    assert [snap()[2][k] for k in ("queued_at", "started_at")] == [queued_at, sub["started_at"]]

    ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "done"}))
    ended = status(cf, kid)["ended_at"]
    assert (snap()[2]["status"], when(snap()[2]["ended_at"])) == ("done", ended)
    step(cf, root, "d1", "done", child_task_id=kid, **lines)
    assert when(snap()[2]["ended_at"]) == ended, "how it ended is settled"
    assert snap()[1]["d1"]["ended_at"]


def test_a_draft_that_starts_over_still_knows_when_everything_began(cf, world, generic):  # noqa: F811
    room, root = world["room"], lead(cf, world)
    kid = subagent(cf, root, title="Read filings")["task_id"]
    began = cf.sql("select created_at from task where task_id = %s", kid)[0]["created_at"]
    stream(cf, root, "", 0, "clear")
    # The first thing heard is a step of the subagent, which says nothing about its title.
    step(cf, kid, "s7")
    got = draft(room, root).snapshot()
    (sub,) = got["subagents"]
    assert (sub["title"], when(sub["started_at"]), sub["first_step_id"]) == ("Read filings", began, "s7")
    assert when(got["started_at"]) == cf.sql("select created_at from task where task_id = %s", root)[0]["created_at"]


def test_a_time_that_is_none_does_not_break_the_step(cf, world, generic):  # noqa: F811
    room, root = world["room"], lead(cf, world)
    step(cf, root, "a", "done", started_at="yesterday", ended_at="not a time")
    (a,) = draft(room, root).snapshot()["activities"]
    assert when(a["started_at"]) and when(a["ended_at"])


def test_open_pages_hear_the_same_times(cf, world, generic):  # noqa: F811
    room, root = world["room"], lead(cf, world)
    kid, marker = subagent(cf, root, title="Read filings")["task_id"], cf.uid("marker")
    seen = {}

    def act():
        step(cf, root, "d1", tool="delegate.subagent", child_task_id=kid, title="Read filings")
        step(cf, kid, "s1")
        step(cf, kid, "s1", "done")
        ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "cancelled"}))
        seen.update(draft(room, root).snapshot())
        stream(cf, lead(cf, world), marker)

    (frames,) = heard(room, [world["ann"]], act, marker)
    frames = [f for f in frames if f.get("task_id") == root]
    delegated, _running, done, ended = frames
    kept = {a["step_id"]: a for a in seen["activities"]}
    for frame, entry in ((delegated, kept["d1"]), (done, kept["s1"])):
        assert [frame.get(k) for k in ("title", "started_at", "ended_at")] == [
            entry.get(k) for k in ("title", "started_at", "ended_at")
        ]
        assert frame["title"] == "Read filings" and frame["started_at"]
    assert (ended["kind"], ended["status"]) == ("subagent", "cancelled")
    assert ended["ended_at"] == seen["subagents"][0]["ended_at"]
    assert not [k for f in frames for k in f if k.startswith("_")]


@pytest.mark.parametrize("queued", [False, True])
def test_every_frame_says_all_that_a_snapshot_would(cf, world, generic, queued):  # noqa: F811
    room, root = world["room"], lead(cf, world)
    kid, marker = subagent(cf, root, title="Read filings")["task_id"], cf.uid("marker")
    line = {"tool": "delegate.subagent", "title": "Read filings", "args_preview": "Read the last four"}
    kept = []

    def act():
        def then(call, *args, **kwargs):
            call(cf, *args, **kwargs)
            kept.append(draft(room, root).snapshot())

        then(stream, root, "On it", 1)
        if queued:
            then(step, root, "d1", "queued", detail="In line", **line)
        then(step, root, "d1", child_task_id=kid, started_at="2026-01-02T03:04:05Z", **line)
        then(step, kid, "s1", label="Read 10-K")
        then(step, kid, "s1", "waiting", label="Read 10-K")
        then(step, root, "d1", "waiting", child_task_id=kid, detail="Waiting for approval decision", **line)
        then(step, kid, "s1", "done", label="Read 10-K")
        then(lambda *_: ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "done"})))
        then(step, root, "d1", "done", child_task_id=kid, **line)
        then(stream, root, "On it. Done.", 2)
        stream(cf, lead(cf, world), marker)

    (frames,) = heard(room, [world["ann"]], act, marker)
    frames = [f for f in frames if f.get("task_id") == root]
    assert len(frames) == len(kept)
    began = cf.sql("select created_at from task where task_id = %s", root)[0]["created_at"]
    for frame, snap in zip(frames, kept, strict=True):
        assert frame["run_started_at"] == snap["started_at"] and when(frame["run_started_at"]) == began
        # Pages whose own clock is off go by this one. The words of the answer are too many to say it with each.
        assert ("server_time" in frame) == (frame["kind"] in ("activity", "subagent"))
        about = frame["kind"] == "subagent" or frame.get("child_task_id") or frame.get("agent_task_id") == kid
        assert bool(about) == ("subagent" in frame)
        if about:
            assert [frame["subagent"]] == snap["subagents"], frame["kind"]

    last = frames[-2]["subagent"]
    assert when(last["started_at"]) == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC), "when the lead's step says it began"
    if queued:
        assert last["queued_at"] == frames[1]["queued_at"]
    else:
        assert last["queued_at"] == last["started_at"], "it never waited"
    assert (last["status"], last["brief"], last["first_step_id"], last["step_count"]) == ("done", "Read the last four", "s1", 1)


def test_the_first_title_stands(cf, world, generic):  # noqa: F811
    room, root = world["room"], lead(cf, world)
    kid = subagent(cf, root, title="Third")["task_id"]
    line = {"tool": "delegate.subagent"}

    def titles():
        got = draft(room, root).snapshot()
        return [a.get("title") for a in got["activities"]], [s.get("title") for s in got["subagents"]]

    step(cf, root, "d1", "queued", **line)
    assert titles() == ([None], [])
    step(cf, root, "d1", "queued", title="First", **line)
    step(cf, root, "d1", title="Second", child_task_id=kid, **line)
    assert titles() == (["First"], ["First"])
    step(cf, kid, "s1")
    step(cf, kid, "s1", "done", title="Fourth")
    step(cf, root, "d1", "done", title="Fifth", child_task_id=kid, **line)
    assert titles() == (["First", "Third"], ["First"])

    # Known by its own steps first, before the lead's step for it.
    stream(cf, root, "", 0, "clear")
    step(cf, kid, "s2")
    step(cf, root, "d1", title="Second", child_task_id=kid, **line)
    assert titles() == (["Third", "Second"], ["Third"])
