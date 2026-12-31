"""Subagents: what ends with them, what doesn't, what they may do, and what the audit trail keeps of their sandboxes."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from importlib import resources

import httpx
import jwt
import psycopg
import pytest
from conftest import ok


@pytest.fixture()
def world(cf):
    credit, deal = cf.group("credit"), cf.group("deal")
    ann = cf.principal("ann", groups=[credit, deal])
    bob = cf.principal("bob", groups=[credit])
    role = cf.uid("lead")
    ok(
        cf.s.post(
            "/v1/agent-definitions",
            json={
                "role": role,
                "version": 1,
                "tools": ["store1.search", "docs.read", "sandbox.*", "actions.email_send"],
            },
        )
    )
    room = cf.space(ann, [bob])
    return {
        "ann": ann,
        "bob": bob,
        "role": role,
        "room": room,
        "credit": cf.label([credit]),
        "deal": cf.label([deal]),
    }


def lead(cf, w, room=None, who=None):
    return cf.task(room or w["room"], who or w["ann"], role=w["role"])["task_id"]


def child(cf, w, parent, **extra):
    return ok(cf.s.post("/v1/tasks", json={"agent_role": w["role"], "parent_task_id": parent, **extra}))[
        "task_id"
    ]


def status(cf, task):
    return cf.sql("select status, ended_at from task where task_id = %s", task)[0]


def ask(cf, task):
    """An approval this task is waiting for."""
    return ok(
        cf.s.post(
            "/v1/approvals",
            json={
                "task_id": task,
                "tool": "actions.email_send",
                "args_digest": f"sha256:{uuid.uuid4().hex}",
                "summary": {"action": "Send email", "to": ["x@example.com"], "subject": "s"},
            },
        )
    )["approval_id"]


def background(cf, w, **extra):
    """A run that a feature started, which ends with a result."""
    from session_svc.app import db
    from session_svc.tasks.creation import _create_task_in_tx

    with db.tx() as conn:
        return _create_task_in_tx(
            conn,
            agent_role=w["role"],
            space_id=w["room"],
            requested_by=w["ann"],
            purpose="subagent_test",
            purpose_ref="1",
            **extra,
        )["task_id"]


def approval(cf, approval_id):
    return cf.sql("select status from approval where approval_id = %s", approval_id)[0]["status"]


def stream(cf, task, text, seq=1, kind="token", **extra):
    return ok(cf.s.post(f"/v1/tasks/{task}/stream", json={"kind": kind, "seq": seq, "text": text, **extra}))


def step(cf, task, step_id, status="running", **extra):
    """One step of an agent, as the harness reports it."""
    body = {
        "kind": "activity",
        "step_id": step_id,
        "tool": "docs.read",
        "label": f"Step {step_id}",
        "status": status,
        **extra,
    }
    return ok(cf.s.post(f"/v1/tasks/{task}/stream", json=body))


def draft(room, task):
    from session_svc.live.hub.live_hub import hub

    return hub._drafts.get(room, {}).get(task)


def mint(cf, task, tool):
    return cf.b.post("/v1/task-tokens", json={"task_id": task, "tool": tool})


@pytest.mark.parametrize("ended", ["done", "failed", "cancelled"])
def test_a_subagent_that_ends_leaves_the_leads_live_answer_running(cf, world, monkeypatch, ended):
    from session_svc.live.hub.live_hub import hub

    room, root = world["room"], lead(cf, world)
    one, other = child(cf, world, root), child(cf, world, root)
    mine, theirs, roots = ask(cf, one), ask(cf, other), ask(cf, root)
    stream(cf, root, "before", 1)

    heard, real = [], hub.publish_space_event
    monkeypatch.setattr(hub, "publish_space_event", lambda *a, **k: (heard.append(a[1]), real(*a, **k))[1])
    ok(cf.s.post(f"/v1/tasks/{one}/status", json={"status": ended, "usage": {"input": 7}}))

    assert "status" not in heard, "the room must not be told that the run ended"
    got = cf.sql("select status, ended_at, usage from task where task_id = %s", one)[0]
    assert got["status"] == ended and got["ended_at"] and got["usage"] == {"input": 7}
    assert (approval(cf, mine), approval(cf, theirs), approval(cf, roots)) == (
        "cancelled",
        "pending",
        "pending",
    )
    assert status(cf, root)["status"] == status(cf, other)["status"] == "running"

    assert "ignored" not in stream(cf, root, "before and after", 2)
    assert draft(room, root).text == "before and after"
    assert "ignored" not in step(cf, other, "s1", role="analyst"), "a sibling is still at work"
    assert "ignored" not in stream(cf, root, "before, after and later", 3)
    for kind in ("token", "thinking", "writing"):
        got = stream(cf, other, "a sibling's own words", 99, kind, tool="deck.create")
        assert got == {"ignored": True, "reason": "child_stream_activity_only"}
    assert step(cf, one, "s2")["ignored"], "too late"
    live = draft(room, root)
    assert (live.text, live.thinking, live.phase, live.seq) == ("before, after and later", "", "token", 3)
    assert [(a["agent_task_id"], a["step_id"]) for a in live.activities] == [(other, "s1")]


def test_the_words_of_a_subagent_start_no_live_answer():
    from session_svc.live.hub.live_hub import LiveHub

    hub = LiveHub()
    said = {
        "type": "stream",
        "space_id": "s1",
        "task_id": "root",
        "agent_task_id": "kid",
        "parent_task_id": "root",
    }
    for kind in ("token", "thinking", "writing", "snapshot"):
        assert not hub._apply_to_draft_locked({**said, "kind": kind, "seq": 1, "delta": "mine"})
    assert "root" not in hub._drafts.get("s1", {})
    assert hub._apply_to_draft_locked(
        {**said, "kind": "activity", "step_id": "s1", "tool": "docs.read", "status": "running"}
    )
    assert "root" in hub._drafts["s1"]


def test_a_snapshot_says_what_time_it_is_for_the_server():
    from datetime import UTC, datetime

    from session_svc.live.hub.live_hub import LiveHub

    hub = LiveHub()
    hub._apply_to_draft_locked(
        {"type": "stream", "space_id": "s1", "task_id": "root", "kind": "token", "seq": 1, "delta": "Hi"}
    )
    before = datetime.now(UTC)
    (snap,) = hub.active_snapshots("s1")
    assert before <= datetime.fromisoformat(snap["server_time"]) <= datetime.now(UTC)
    assert snap["started_at"] <= snap["server_time"]


@pytest.fixture()
def published(monkeypatch):
    """Every frame sent to the open pages."""
    from session_svc.live.hub.live_hub import hub

    sent, real = [], hub.publish_stream
    monkeypatch.setattr(hub, "publish_stream", lambda **k: (sent.append(k), real(**k))[1])
    return sent


def test_only_the_steps_of_a_subagent_reach_the_live_answer(cf, world, published):
    room, root = world["room"], lead(cf, world)
    kid = child(cf, world, root)
    stream(cf, root, "The answer", 5, role="lead")
    stream(cf, root, "Thinking it over", 6, "thinking", role="lead")
    stream(cf, root, "", 7, "writing", role="lead", tool="deck.create", lines=12)
    before = draft(room, root).snapshot()
    published.clear()
    for kind in ("token", "thinking", "writing", "clear"):
        got = stream(cf, kid, "mine", 50, kind, role="analyst", tool="docs.read", lines=1)
        assert got == {"ignored": True, "reason": "child_stream_activity_only"}
    assert published == [] and draft(room, root).snapshot() == before

    ok(
        cf.s.post(
            f"/v1/tasks/{kid}/stream",
            json={
                "kind": "activity",
                "seq": 90,
                "role": "analyst",
                "step_id": "s1",
                "tool": "docs.read",
                "label": "Read the filing",
                "agent_task_id": "t_forged",
                "parent_task_id": "t_forged",
                "child_task_id": "t_forged",
            },
        )
    )
    after = draft(room, root).snapshot()
    kept = ("role", "phase", "writing", "seq", "text", "thinking")
    assert {k: after[k] for k in kept} == {k: before[k] for k in kept}
    assert before["writing"] and before["phase"] == "writing" and before["seq"] == 7
    (seen,) = after["activities"]
    assert (seen["agent_task_id"], seen["parent_task_id"]) == (kid, root) and "child_task_id" not in seen
    assert (published[0]["task_id"], published[0]["agent_task_id"], published[0]["parent_task_id"]) == (
        root,
        kid,
        root,
    )

    assert "ignored" not in stream(cf, root, "The answer, longer", 8)
    assert draft(room, root).text == "The answer, longer"


def test_a_subagent_that_says_no_role_has_its_tasks_role(cf, world):
    room, root = world["room"], lead(cf, world)
    kid = child(cf, world, root)
    step(cf, kid, "s1")
    live = draft(room, root)
    assert live.role == "lead" and live.phase == "" and live.activities[0]["role"] == world["role"]


def test_the_live_answer_says_how_each_subagent_stands(cf, world):
    room, root = world["room"], lead(cf, world)
    one, two = child(cf, world, root), child(cf, world, root)

    def subs():
        return {s["task_id"]: s for s in draft(room, root).snapshot()["subagents"]}

    brief = {"tool": "delegate.analyst", "args_preview": "Compare the margins"}
    step(cf, root, "d1", child_task_id=one, **brief)
    step(cf, root, "d2", "waiting", child_task_id=two, tool="delegate.researcher", detail="Queued")
    assert (
        subs()[one]
        | {
            "task_id": one,
            "parent_task_id": root,
            "role": "analyst",
            "status": "running",
            "step_count": 0,
            "brief": "Compare the margins",
        }
        == subs()[one]
    )
    assert (subs()[two]["status"], subs()[two]["detail"]) == ("waiting", "Queued")

    step(cf, one, "s1", role="analyst")
    step(cf, one, "s1", "done", role="analyst")
    step(cf, one, "s2", "waiting", role="analyst")
    assert (subs()[one]["status"], subs()[one]["step_count"], subs()[one]["last_step_label"]) == (
        "waiting",
        2,
        "Step s2",
    )
    step(cf, one, "s3", role="analyst")
    assert subs()[one]["status"] == "running", "one of its steps waits and another goes on"

    stream(cf, root, "so far", 3)
    ok(cf.s.post(f"/v1/tasks/{one}/status", json={"status": "failed"}))
    live = draft(room, root)
    assert (live.text, live.phase, live.seq) == ("so far", "token", 3), (
        "the end of a subagent leaves the answer alone"
    )
    assert subs()[one]["status"] == "failed" and subs()[two]["status"] == "waiting"
    step(cf, root, "d1", "running", child_task_id=one, **brief)
    assert subs()[one]["status"] == "failed", "a late frame doesn't bring it back"


def test_a_subagent_in_line_for_a_slot_stays_in_line_until_it_works_again(cf, world):
    room, root = world["room"], lead(cf, world)
    kid = child(cf, world, root)

    def sub():
        (got,) = draft(room, root).snapshot()["subagents"]
        return got["status"], got.get("detail")

    link = {"tool": "delegate.analyst", "child_task_id": kid}
    step(cf, root, "d1", **link)
    step(cf, kid, "s1", "waiting", role="analyst")
    step(cf, root, "d1", "waiting", detail="Waiting for approval decision", **link)
    assert sub() == ("waiting", "Waiting for approval decision")
    step(cf, root, "d1", "queued", detail="No room yet", **link)
    assert sub() == ("queued", "No room yet")
    for late in ("done", "waiting"):
        step(cf, kid, "s2", late, role="analyst")
        assert sub() == ("queued", "No room yet"), "sent before it got in line"
    step(cf, kid, "s1", "running", role="analyst")
    assert sub() == ("running", None)


def test_a_step_can_only_name_a_subagent_of_its_own_run(cf, world, published):
    room, root, other = world["room"], lead(cf, world), lead(cf, world)
    mine, foreign = child(cf, world, root), child(cf, world, other)
    for named in (foreign, other, root, "t_none"):
        assert "ignored" not in step(cf, root, "d1", tool="delegate.analyst", child_task_id=named)
        assert published[-1]["child_task_id"] is None
    live = draft(room, root)
    assert not live.subagents and [a["step_id"] for a in live.activities] == ["d1"], (
        "the step itself is shown"
    )
    assert "child_task_id" not in live.activities[0]
    step(cf, root, "d1", tool="delegate.analyst", child_task_id=mine)
    assert published[-1]["child_task_id"] == mine and list(live.subagents) == [mine]


def heard(room, viewers, act, until):
    """What each of ``viewers`` gets on their open page while ``act`` runs, up to a frame that has ``until`` in it."""
    from session_svc.app import db
    from session_svc.live.realtime_api import build_realtime_router

    routes = build_realtime_router(db).routes
    live = next(r.endpoint for r in routes if getattr(r, "path", "") == "/v1/spaces/{space_id}/live-stream")

    async def drain(pages):
        got = []
        async for chunk in pages:
            text = chunk.decode() if isinstance(chunk, bytes) else str(chunk)
            got += [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]
            if until in text:
                return got

    async def run():
        pages = [(await live(room, viewer=v)).body_iterator for v in viewers]
        tasks = [asyncio.create_task(drain(p)) for p in pages]
        await asyncio.to_thread(act)
        try:
            return await asyncio.wait_for(asyncio.gather(*tasks), timeout=10)
        finally:
            for p in pages:
                await p.aclose()

    return asyncio.run(run())


def test_who_may_not_see_a_subagents_steps_does_not_hear_that_it_ended(cf, world):
    room, root = world["room"], lead(cf, world)
    kid, marker = child(cf, world, root), cf.uid("marker")
    cf.sql(
        "insert into read_log (task_id, root_task_id, label_id, server) values (%s, %s, %s, 'store1')",
        kid,
        root,
        world["deal"],
    )

    def act():
        step(cf, kid, "s1", role="analyst")
        ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "failed"}))
        stream(cf, lead(cf, world), marker)

    ann, bob = heard(room, [world["ann"], world["bob"]], act, marker)
    of_run = [
        (e["kind"], e.get("agent_task_id") or e.get("child_task_id"), e["status"])
        for e in ann
        if e.get("task_id") == root
    ]
    assert of_run == [("activity", kid, "running"), ("subagent", kid, "failed")]
    assert marker in json.dumps(bob)
    assert root not in json.dumps(bob) and kid not in json.dumps(bob)


def test_other_replicas_hear_of_a_subagents_steps_and_its_end(cf, world):
    """Another pod's hub gets the frames over Postgres, one too large for a notification among them."""
    from session_svc.live.hub.live_hub import LiveHub

    room, root = world["room"], lead(cf, world)
    kid, name, long = child(cf, world, root), cf.uid("replica"), "é" * 1200
    other = LiveHub()

    async def run():
        q, unsub = other.subscribe(room)
        url = os.environ["CONCLAVE_APP_DB_URL"]
        other.start_pg_listener(lambda: psycopg.connect(url, autocommit=True, application_name=name))
        try:
            deadline = time.monotonic() + 10
            while not cf.sql(
                "select 1 from pg_stat_activity where application_name = %s and query like 'listen%%'", name
            ):
                assert time.monotonic() < deadline, "it never listened"
                await asyncio.sleep(0.02)

            def act():
                step(
                    cf,
                    root,
                    "d1",
                    tool="delegate.analyst",
                    child_task_id=kid,
                    args_preview="Compare the margins",
                )
                step(cf, kid, "s1", role="analyst")
                step(cf, kid, "s1", "failed", role="analyst", detail=long, error=long)
                ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "failed"}))

            await asyncio.to_thread(act)
            got = []
            while not got or got[-1].get("kind") != "subagent":
                got.append(await asyncio.wait_for(q.get(), timeout=10))
            return [e for e in got if e["type"] == "stream"]
        finally:
            unsub()
            other.stop()

    frames = asyncio.run(run())
    assert [(e["kind"], e.get("agent_task_id"), e.get("child_task_id"), e["status"]) for e in frames] == [
        ("activity", root, kid, "running"),
        ("activity", kid, None, "running"),
        ("activity", kid, None, "failed"),
        ("subagent", None, kid, "failed"),
    ]
    assert (frames[2]["detail"], frames[2]["error"]) == (long, long)
    assert [e.get("step_count") for e in frames] == [None, 1, 1, None], "the same step isn't counted twice"
    spilled = cf.sql("select payload from live_frame_spillover where space_id = %s", room)
    assert [r["payload"]["agent_task_id"] for r in spilled] == [kid], (
        "the large one didn't fit in a notification"
    )

    live = other._drafts[room][root]
    assert [(a["agent_task_id"], a["status"]) for a in live.activities] == [
        (root, "running"),
        (kid, "failed"),
    ]
    assert (live.subagents[kid]["status"], live.subagents[kid]["brief"]) == ("failed", "Compare the margins")
    assert frames[-1]["subagent"] == live.subagents[kid] == draft(room, root).subagents[kid], (
        "the same on every replica"
    )
    assert {e["run_started_at"] for e in frames} == {live.started_at} == {draft(room, root).started_at}


def test_busy_subagents_never_push_out_each_others_steps():
    from session_svc.live.drafts import MAX_ACTIVITIES_PER_AGENT, MAX_TOTAL_ACTIVITIES, TaskStreamDraft

    live = TaskStreamDraft(task_id="root", space_id="s", epoch=1, role="lead")

    def add(agent, n):
        event = {
            "step_id": f"s{n}",
            "tool": "docs.read",
            "agent_task_id": agent,
            "parent_task_id": agent != "root" and "root",
        }
        live.add_activity(event, from_subagent=agent != "root")

    def steps(agent):
        return [a["step_id"] for a in live.activities if a["agent_task_id"] == agent]

    add("root", 0)
    add("quiet", 0)
    for n in range(100):
        add("busy", n)
    assert steps("root") == steps("quiet") == ["s0"], "the same step id in another agent is another step"
    assert steps("busy") == [f"s{n}" for n in range(100 - MAX_ACTIVITIES_PER_AGENT, 100)]
    assert live.subagents["busy"]["step_count"] == 100

    for agent in range(8):
        for n in range(MAX_ACTIVITIES_PER_AGENT):
            add(f"a{agent}", n)
    assert len(live.activities) == MAX_TOTAL_ACTIVITIES
    assert steps("root") == steps("quiet") == ["s0"], "the ones with the most steps give way"
    assert all(steps(f"a{agent}")[-1] == f"s{MAX_ACTIVITIES_PER_AGENT - 1}" for agent in range(8))


def test_ending_the_lead_ends_the_live_answer_and_everything_under_it(cf, world):
    room, root = world["room"], lead(cf, world)
    kid = child(cf, world, root)
    waiting = ask(cf, kid)
    stream(cf, root, "text")
    ok(cf.s.post(f"/v1/tasks/{root}/status", json={"status": "failed"}))
    assert draft(room, root) is None
    assert status(cf, root)["status"] == status(cf, kid)["status"] == "failed"
    assert approval(cf, waiting) == "cancelled"
    assert stream(cf, root, "late", 9)["ignored"] and step(cf, kid, "late")["ignored"]
    assert draft(room, root) is None


def scope(cf, task, labels=()):
    return ok(cf.s.post(f"/v1/tasks/{task}/sandbox-scope", json={"label_ids": list(labels)}))


def alive(cf, sc):
    keys = (
        "space_id",
        "epoch",
        "thread_root_id",
        "root_task_id",
        "background",
        "session_kind",
        "owner_task_id",
    )
    return ok(cf.s.post("/v1/sandbox-scopes/check", json={"scopes": [{k: sc[k] for k in keys}]}))["scopes"][0]


def test_a_subagent_has_a_session_of_its_own_that_names_its_leads(cf, world):
    root = lead(cf, world)
    one, two = child(cf, world, root), child(cf, world, root)
    top, a, b = scope(cf, root), scope(cf, one), scope(cf, two)
    assert (top["session_kind"], top["owner_task_id"], top["parent_scope_key"]) == (
        "conversation",
        None,
        None,
    )
    assert (a["key"], b["key"]) == (f"sub:{one}", f"sub:{two}")
    assert a["session_kind"] == "sub" and a["owner_task_id"] == one and not a["background"]
    assert a["parent_scope_key"] == b["parent_scope_key"] == top["key"]
    assert a["root_task_id"] == root and a["reset_marker"] == 0


def test_starting_fresh_in_a_chat_starts_its_subagents_fresh_too(cf, world):
    room = world["room"]

    def reset(thread=None):
        ok(
            cf.s.post(
                f"/v1/spaces/{room}/python-session/reset",
                json={"actor": world["ann"], "thread_root_id": thread},
            )
        )

    def markers(task):
        sc = scope(cf, task)
        return sc["reset_marker"], alive(cf, sc)["reset_marker"]

    thread = cf.message(room, world["ann"], "a thread")["message_id"]
    root = lead(cf, world)
    in_thread = cf.task(room, world["ann"], role=world["role"], thread_root_id=thread)["task_id"]
    run = background(cf, world)
    kid, thread_kid, run_kid = (child(cf, world, t) for t in (root, in_thread, run))
    assert scope(cf, run_kid)["parent_scope_key"] == f"run:{run}"
    assert markers(kid) == markers(thread_kid) == markers(run_kid) == (0, 0)

    reset()
    main = markers(root)
    assert main[0] == main[1] > 0 and markers(kid) == main
    assert markers(thread_kid) == markers(run_kid) == (0, 0), (
        "another conversation, and one that can't be reset"
    )
    reset(thread)
    assert markers(thread_kid) == markers(in_thread) > main
    assert markers(kid) == main and markers(run_kid) == (0, 0)


def test_a_subagents_session_is_kept_until_its_run_ends(cf, world):
    root = lead(cf, world)
    one, two, three = (child(cf, world, root) for _ in range(3))
    a, b, stopped, top = scope(cf, one), scope(cf, two), scope(cf, three), scope(cf, root)
    assert all(alive(cf, s)["alive"] and alive(cf, s)["running"] for s in (a, b, stopped, top))
    ok(cf.s.post(f"/v1/tasks/{one}/status", json={"status": "done"}))
    ok(cf.s.post(f"/v1/tasks/{three}/status", json={"status": "cancelled"}))
    kept = alive(cf, a)
    assert kept["alive"] and not kept["running"], "its lead may still want its files, but it needs no sandbox"
    assert not scope(cf, one)["allowed"], "it can't use the session itself any more"
    assert not alive(cf, stopped)["alive"] and alive(cf, b)["running"]

    cf.sql("update task set status = 'done' where task_id = %s", root)
    assert status(cf, two)["status"] == "running" and not alive(cf, b)["alive"]
    assert alive(cf, top)["alive"], "the conversation's own session outlives the run"

    assert not alive(cf, a)["alive"]

    again = lead(cf, world)
    c = scope(cf, child(cf, world, again))
    assert alive(cf, c)["alive"]
    cf.sql(
        "update epoch set end_reason = 'revocation' where space_id = %s and epoch = %s",
        c["space_id"],
        c["epoch"],
    )
    assert not alive(cf, c)["alive"]


@pytest.mark.parametrize("ended", ["done", "failed"])
def test_a_lead_can_put_a_subagent_that_is_done_back_to_work(cf, world, ended):
    root = lead(cf, world)
    one = child(cf, world, root)
    before = scope(cf, one)
    call = {"tool": "delegate.subagent", "child_task_id": one}
    step(cf, root, "d1", **call)
    ok(cf.s.post(f"/v1/tasks/{one}/status", json={"status": ended}))
    assert mint(cf, one, "docs.read").status_code >= 400

    got = ok(cf.s.post(f"/v1/tasks/{one}/reopen"))
    assert (got["task_id"], got["status"], got["ended_at"]) == (one, "running", None)
    assert ok(mint(cf, one, "docs.read")) and scope(cf, one)["key"] == before["key"]
    assert ok(cf.s.post(f"/v1/tasks/{one}/reopen"))["status"] == "running", "asked twice"

    step(cf, root, "d1", **call)
    assert draft(world["room"], root).subagents[one]["status"] == ended
    step(cf, root, "d2", **call)
    shown = draft(world["room"], root).subagents[one]
    assert shown["status"] == "running" and "ended_at" not in shown
    ok(cf.s.post(f"/v1/tasks/{one}/status", json={"status": "done"}))
    assert draft(world["room"], root).subagents[one]["status"] == "done"


def test_who_cannot_be_put_back_to_work(cf, world):
    root = lead(cf, world)
    stopped, late = child(cf, world, root), child(cf, world, root)
    assert cf.s.post(f"/v1/tasks/{root}/reopen").status_code == 400
    ok(cf.s.post(f"/v1/tasks/{stopped}/status", json={"status": "cancelled"}))
    assert cf.s.post(f"/v1/tasks/{stopped}/reopen").status_code == 409
    ok(cf.s.post(f"/v1/tasks/{late}/status", json={"status": "done"}))
    ok(cf.s.post(f"/v1/tasks/{root}/status", json={"status": "done"}))
    assert cf.s.post(f"/v1/tasks/{late}/reopen").status_code == 409
    assert status(cf, late)["status"] == "done"


def save(cf, w, task, name="summary.xlsx"):
    return ok(
        cf.s.post(
            "/v1/artifacts",
            json={
                "space_id": w["room"],
                "epoch": 1,
                "task_id": task,
                "label_ids": [w["credit"]],
                "uri": "file:///tmp/x",
                "kind": "xlsx",
                "name": name,
                "revise_same_name": True,
            },
        )
    )


def test_siblings_that_save_the_same_name_make_two_files(cf, world):
    root = lead(cf, world)
    one, two = child(cf, world, root), child(cf, world, root)
    a, b, top = save(cf, world, one), save(cf, world, two), save(cf, world, root)
    assert len({x["series_id"] for x in (a, b, top)}) == 3 and {x["version"] for x in (a, b, top)} == {1}
    again = save(cf, world, one)
    assert (again["series_id"], again["version"]) == (a["series_id"], 2)
    got = cf.sql("select version from artifact where series_id = %s", b["series_id"])
    assert [r["version"] for r in got] == [1], "a sibling's file is untouched"


@pytest.mark.parametrize("ended", ["failed", "cancelled"])
def test_files_of_a_subagent_that_did_not_finish_are_only_in_the_lineage(cf, world, ended):
    root = lead(cf, world)
    bad, good, busy = (child(cf, world, root) for _ in range(3))
    names = {"bad.xlsx": bad, "good.xlsx": good, "busy.xlsx": busy, "lead.xlsx": root}
    made = {name: save(cf, world, task, name)["artifact_id"] for name, task in names.items()}
    uploaded = cf.upload(world["room"], world["ann"], "by-hand.pdf", label_ids=[world["credit"]])

    def listed():
        rows = ok(cf.s.get(f"/v1/spaces/{world['room']}/artifacts", params={"viewer": world["ann"]}))
        details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))
        return {a["artifact_id"] for a in rows}, {a["artifact_id"] for a in details["artifacts"]}

    assert listed() == ({*made.values(), uploaded}, set(made.values()))
    ok(cf.s.post(f"/v1/tasks/{bad}/status", json={"status": ended}))
    ok(cf.s.post(f"/v1/tasks/{good}/status", json={"status": "done"}))
    kept = {i for name, i in made.items() if name != "bad.xlsx"}
    assert listed() == ({*kept, uploaded}, kept)

    comp = cf.principal("comp", is_compliance=True)
    cf.sql(
        """update approval set stages = '[{"role": "compliance"}]' where approval_id = %s""", ask(cf, root)
    )

    ok(cf.s.post(f"/v1/tasks/{root}/status", json={"status": "failed"}))
    assert listed() == (
        {made["good.xlsx"], made["lead.xlsx"], uploaded},
        {made["good.xlsx"], made["lead.xlsx"]},
    )

    for viewer in (world["ann"], comp):
        got = ok(cf.s.get("/v1/lineage", params={"viewer": viewer, "task_id": root}))
        assert {f"artifact:{i}" for i in made.values()} <= {n["id"] for n in got["nodes"]}
        assert {"from": f"task:{bad}", "to": f"artifact:{made['bad.xlsx']}", "relation": "exported"} in got[
            "edges"
        ]


def test_a_file_a_subagent_made_counts_when_judging_a_short_answer(cf, world):
    from session_svc.verification.checks.recipients import _is_trivial_confirmation

    root = lead(cf, world)
    kid = child(cf, world, root)
    check = {"subject_kind": "message", "required": False, "space_id": world["room"], "root_task_id": root}
    with cf.tx() as conn:
        assert not _is_trivial_confirmation(conn, check, "Made the deck.", [])
    save(cf, world, kid)
    save(cf, world, lead(cf, world))
    with cf.tx() as conn:
        assert _is_trivial_confirmation(conn, check, "Made the deck.", [])
        other = {**check, "root_task_id": lead(cf, world)}
        assert not _is_trivial_confirmation(conn, other, "Made the deck.", [])


@pytest.mark.parametrize("ended", ["failed", "cancelled"])
def test_a_file_of_a_subagent_that_did_not_finish_does_not_count(cf, world, ended):
    from session_svc.verification.checks.recipients import _is_trivial_confirmation

    root = lead(cf, world)
    bad, good = child(cf, world, root), child(cf, world, root)
    check = {"subject_kind": "message", "required": False, "space_id": world["room"], "root_task_id": root}

    def trivial():
        with cf.tx() as conn:
            return _is_trivial_confirmation(conn, check, "Made the deck.", [])

    save(cf, world, bad)
    assert trivial()
    ok(cf.s.post(f"/v1/tasks/{bad}/status", json={"status": ended}))
    assert not trivial()
    save(cf, world, good)
    ok(cf.s.post(f"/v1/tasks/{good}/status", json={"status": "done"}))
    assert trivial()


@pytest.mark.parametrize("ended", ["failed", "cancelled"])
def test_search_offers_no_file_of_a_subagent_that_did_not_finish(cf, world, ended):
    from session_svc.search.sources.results import SOURCES

    room, word = world["room"], cf.uid("zebra")
    root = lead(cf, world)
    bad, good = child(cf, world, root), child(cf, world, root)
    assert {"file", "scenario", "diagram"} <= set(SOURCES)

    def put(task, name, kind="xlsx", text="", **extra):
        made = ok(
            cf.s.post(
                "/v1/artifacts",
                json={
                    "space_id": room,
                    "epoch": 1,
                    "task_id": task,
                    "label_ids": [world["credit"]],
                    "uri": "file:///tmp/x",
                    "kind": "xlsx",
                    "name": name,
                    "title": name,
                    **extra,
                },
            )
        )["artifact_id"]
        cf.sql("update artifact set kind = %s where artifact_id = %s", kind, made)
        if text:
            cf.sql(
                """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
                   values (%s, %s, %s, 1, null, 0, 'Notes', %s)""",
                f"chunk_{made}",
                made,
                room,
                text,
            )
        return made

    def found(kind, q=word):
        got = ok(
            cf.s.post(
                "/v1/search", params={"viewer": world["ann"]}, json={"q": q, "kinds": [kind], "limit": 30}
            )
        )
        return {h["id"]: h for g in got["groups"] for h in g["items"]}

    made = {
        (who, kind): put(task, f"{word} {who}.xlsx", kind)
        for who, task in (("bad", bad), ("good", good), ("lead", root))
        for kind in ("xlsx", "scenario", "diagram")
    }
    secret = cf.uid("quagga")
    in_text = {
        who: put(task, f"plain {who}.xlsx", text=f"about the {secret}")
        for who, task in (("bad", bad), ("good", good))
    }
    uploaded = cf.upload(room, world["ann"], f"{word} by hand.pdf", label_ids=[world["credit"]])
    first = put(good, f"{word} deck.xlsx")
    second = put(bad, f"{word} deck.xlsx")
    cf.sql(
        "update artifact set version = 2, series_id = (select series_id from artifact where artifact_id = %s) where artifact_id = %s",
        first,
        second,
    )

    assert {made["bad", "xlsx"], made["good", "xlsx"], made["lead", "xlsx"], uploaded, second} <= set(
        found("file")
    )
    assert set(found("file", secret)) == set(in_text.values())
    for kind in ("scenario", "diagram"):
        assert set(found(kind)) == {made[who, kind] for who in ("bad", "good", "lead")}

    ok(cf.s.post(f"/v1/tasks/{bad}/status", json={"status": ended}))
    files = found("file")
    assert set(files) == {made["good", "xlsx"], made["lead", "xlsx"], uploaded, first}
    assert not files[first].get("older_version"), "a version nobody is offered doesn't make this one old"
    assert set(found("file", secret)) == {in_text["good"]}
    for kind in ("scenario", "diagram"):
        assert set(found(kind)) == {made[who, kind] for who in ("good", "lead")}


def test_a_subagent_cannot_delegate_further(cf, world):
    kid = child(cf, world, lead(cf, world))
    body = {"agent_role": world["role"], "parent_task_id": kid}
    r = cf.s.post("/v1/tasks", json=body)
    assert (r.status_code, r.json()["detail"]) == (400, "nested delegation beyond depth 1 is not permitted")
    ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "done"}))
    assert cf.s.post("/v1/tasks", json=body).status_code == 400
    assert cf.s.post("/v1/tasks", json={**body, "parent_task_id": "t_none"}).status_code == 404


def test_allowed_tools_only_ever_narrow_a_subagent(cf, world):
    root = lead(cf, world)

    def tools(allowed):
        return set(
            cf.sql(
                "select scope from task where task_id = %s", child(cf, world, root, allowed_tools=allowed)
            )[0]["scope"]
        )

    assert tools(["store1.search"]) == {"store1.search"}
    assert tools(["sandbox.python", "crm.search"]) == {"sandbox.python"}, "nothing the lead doesn't have"
    assert tools(["sandbox.python", "sandbox.reset", "sandbox.release"]) == {"sandbox.python"}
    assert tools([]) == set(), "an empty list means no tools"
    assert tools(None) == {"store1.search", "docs.read", "sandbox.*"}


def test_a_subagent_may_never_reset_or_release_a_sandbox(cf, world):
    from session_svc.config.tool_policy import check_tool_policy_allowed

    root = lead(cf, world)
    kid = child(cf, world, root)
    assert "sandbox.*" in cf.sql("select scope from task where task_id = %s", kid)[0]["scope"]
    ok(mint(cf, kid, "sandbox.python"))
    with cf.tx() as conn:
        rows = {
            t: conn.execute("select * from task where task_id = %s", (t,)).fetchone() for t in (root, kid)
        }
        for tool in ("sandbox.reset", "sandbox.release"):
            refused = mint(cf, kid, tool)
            assert refused.status_code == 403 and "not available to a delegated task" in refused.text
            ok(mint(cf, root, tool))
            assert "not available to a delegated task" in check_tool_policy_allowed(
                conn, rows[kid], None, tool
            )
            assert check_tool_policy_allowed(conn, rows[root], None, tool) is None
        assert check_tool_policy_allowed(conn, rows[kid], None, "sandbox.python") is None


def test_a_subagent_gets_nothing_once_its_run_is_over(cf, world):
    from session_svc.config.tool_policy import check_tool_policy_allowed

    root = lead(cf, world)
    kid = child(cf, world, root)
    ok(mint(cf, kid, "store1.search"))
    cf.sql("update task set status = 'done' where task_id = %s", root)
    refused = mint(cf, kid, "store1.search")
    assert refused.status_code == 403 and "root task is done" in refused.text
    with cf.tx() as conn:
        row = conn.execute("select * from task where task_id = %s", (kid,)).fetchone()
        assert "is done" in check_tool_policy_allowed(conn, row, None, "store1.search")
    cf.sql("update task set root_task_id = 't_gone' where task_id = %s", kid)
    refused = mint(cf, kid, "store1.search")
    assert refused.status_code == 403 and "root task is missing" in refused.text


@pytest.mark.parametrize("ended", ["done", "missing"])
async def test_a_token_minted_before_the_run_ended_is_refused_after(cf, world, monkeypatch, ended):
    from conclave_contracts import TaskTokenClaims
    from conclave_mcp_kit import CoreClient, guard

    root = lead(cf, world)
    kid = child(cf, world, root)
    core = CoreClient("sandbox", session_url="http://core", transport=httpx.ASGITransport(app=cf.s.app))

    async def check(token):
        claims = TaskTokenClaims(**jwt.decode(token, options={"verify_signature": False}))
        monkeypatch.setattr(guard, "current_claims", lambda: claims)
        return await guard.Guard("sandbox", core).check("python")

    of_kid, of_root = (ok(mint(cf, t, "sandbox.python"))["token"] for t in (kid, root))
    assert (await check(of_kid)).claims.task_id == kid and (await check(of_root)).claims.task_id == root

    if ended == "done":
        cf.sql("update task set status = 'done' where task_id = %s", root)
    else:
        cf.sql("update task set root_task_id = 't_gone' where task_id = %s", kid)
    assert status(cf, kid)["status"] == "running"
    with pytest.raises(PermissionError, match="the task must stop"):
        await check(of_kid)


@pytest.fixture()
def handled():
    from session_svc.tasks.launches import outcomes

    seen: list = []
    outcomes.on_result("subagent_test")(lambda conn, o: seen.append(o))
    yield seen
    outcomes._HANDLERS.pop("subagent_test", None)


@pytest.mark.parametrize("body", [{"result": {"value": 1}}, {"error": "gave up"}], ids=["result", "error"])
def test_the_result_of_a_background_run_ends_its_subagents(cf, world, handled, body):
    root = background(cf, world)
    kid, finished = child(cf, world, root), child(cf, world, root)
    waiting, bystander = ask(cf, kid), ask(cf, child(cf, world, lead(cf, world)))
    ok(cf.s.post(f"/v1/tasks/{finished}/status", json={"status": "done"}))
    ok(cf.s.post(f"/v1/tasks/{root}/result", json=body))
    assert status(cf, root)["status"] == ("failed" if "error" in body else "done")
    after = status(cf, kid)
    assert after["status"] == "cancelled" and after["ended_at"]
    assert status(cf, finished)["status"] == "done"
    assert (approval(cf, waiting), approval(cf, bystander)) == ("cancelled", "pending")
    assert len(handled) == (1 if "result" in body else 0)


@contextmanager
def meanwhile(cf, fn):
    """Run ``fn`` at the same time, and wait until it waits for a lock that this side holds."""
    got: list = []
    thread = threading.Thread(target=lambda: got.append(fn()), daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not cf.sql(
        "select 1 from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock' and state = 'active'"
    ):
        assert thread.is_alive() and time.monotonic() < deadline, "it did not wait"
        time.sleep(0.02)
    yield got
    thread.join(10)
    assert not thread.is_alive()


@pytest.mark.parametrize("ended", ["done", "cancelled"])
def test_a_subagent_started_while_its_run_ends_ends_with_it(cf, world, ended):
    from session_svc.tasks.creation import _create_task_in_tx

    root = lead(cf, world)
    with cf.tx() as conn:
        kid = _create_task_in_tx(conn, agent_role=world["role"], parent_task_id=root)["task_id"]
        with meanwhile(cf, lambda: cf.s.post(f"/v1/tasks/{root}/status", json={"status": ended})) as got:
            conn.commit()
    ok(got[0])
    assert status(cf, root)["status"] == status(cf, kid)["status"] == ended


def test_a_subagent_asked_for_while_its_run_ends_is_refused(cf, world):
    from session_svc.tasks.ending import end_run

    root = lead(cf, world)
    body = {"agent_role": world["role"], "parent_task_id": root}
    with cf.tx() as conn:
        end_run(conn, root, "done")
        with meanwhile(cf, lambda: cf.s.post("/v1/tasks", json=body)) as got:
            conn.commit()
    assert got[0].status_code == 409
    assert len(cf.sql("select 1 from task where root_task_id = %s", root)) == 1


def deliver(cf, task, **extra):
    return cf.s.post(f"/v1/tasks/{task}/deliver", json={"body": {"text": "Answer."}, **extra})


def test_only_the_lead_delivers(cf, world):
    root = lead(cf, world)
    kid = child(cf, world, root)
    r = deliver(cf, kid)
    assert r.status_code == 409
    assert r.json()["detail"] == {"error": "task_not_deliverable", "reason": "only a root task may deliver"}
    assert status(cf, root)["status"] == status(cf, kid)["status"] == "running"


@pytest.mark.parametrize("how", ["done", "failed", "blocked", "earlier group", "requester lost access"])
def test_every_way_an_answer_lands_ends_the_subagents_too(cf, world, how):
    room = world["room"]
    root = lead(cf, world)
    kid, finished = child(cf, world, root), child(cf, world, root)
    ok(cf.s.post(f"/v1/tasks/{finished}/status", json={"status": "done"}))
    waiting = ask(cf, kid)
    expected, extra = 200, {}
    if how == "failed":
        extra = {"failed": True}
    if how in ("blocked", "requester lost access"):
        secret = cf.label([cf.group("nobody")])
        cf.sql(
            "insert into read_log (task_id, root_task_id, label_id, server) values (%s, %s, %s, 'store1')",
            kid,
            root,
            secret,
        )
        expected = 403 if how == "blocked" else 409
    if how in ("earlier group", "requester lost access"):
        ok(
            cf.s.post(
                f"/v1/spaces/{room}/members",
                json={
                    "principal_id": cf.principal("cara", groups=[cf.uid("credit")]),
                    "added_by": world["ann"],
                },
            )
        )
        assert cf.sql("select current_epoch from space where space_id = %s", room)[0]["current_epoch"] > 1

    r = deliver(cf, root, **extra)
    assert r.status_code == expected, r.text
    if how == "earlier group":
        assert r.json()["delivered_to"] == "requester"
    assert status(cf, root)["status"] != "running"
    after = status(cf, kid)
    assert after["status"] == "cancelled" and after["ended_at"]
    assert status(cf, finished)["status"] == "done"
    assert approval(cf, waiting) == "cancelled"


def test_the_sweep_ends_subagents_whose_run_is_over(cf, world):
    from session_svc.tasks.ending import end_lost_runs

    over, going, also_over = lead(cf, world), lead(cf, world), lead(cf, world)
    orphan, ended, fine = child(cf, world, over), child(cf, world, also_over), child(cf, world, going)
    waiting, stale, live = ask(cf, orphan), ask(cf, ended), ask(cf, fine)
    cf.sql("update task set status = 'done' where task_id = any(%s)", [over, also_over, ended])
    with cf.tx() as conn:
        end_lost_runs(conn)
    assert status(cf, orphan)["status"] == "cancelled" and status(cf, orphan)["ended_at"]
    assert status(cf, ended)["status"] == "done" and status(cf, fine)["status"] == "running"
    assert (approval(cf, waiting), approval(cf, stale), approval(cf, live)) == (
        "cancelled",
        "cancelled",
        "pending",
    )


def record(cf, task, event_kind="sandbox.created", **extra):
    body = {"task_id": task, "session_id": "pys_1", "session_kind": "sub", "event_kind": event_kind, **extra}
    return cf.s.post("/v1/sandbox-audit", json=body)


def test_sandbox_events_take_their_scope_from_the_task_and_reach_the_audit_trail(cf, world):
    root = lead(cf, world)
    kid = child(cf, world, root)
    made = ok(
        record(
            cf, kid, sandbox_id="sbx_1", detail={"restored": 2}, space_id="elsewhere", root_task_id="t_forged"
        )
    )
    row = cf.sql("select * from sandbox_audit_event where event_id = %s", made["event_id"])[0]
    assert (row["space_id"], row["epoch"], row["task_id"], row["root_task_id"]) == (
        world["room"],
        1,
        kid,
        root,
    )
    assert row["detail"] == {"restored": 2}

    trail = cf.sql(
        "select op, record from audit_event where stream = 'sandbox_audit_event' and record_id = %s",
        made["event_id"],
    )
    assert len(trail) == 1 and trail[0]["record"]["sandbox_id"] == "sbx_1"


def test_a_sandbox_event_sent_twice_is_kept_once(cf, world):
    root = lead(cf, world)
    session, number = cf.uid("pys"), 7

    def send(**extra):
        return ok(
            record(
                cf,
                root,
                **{"session_id": session, "source_event_id": number, "detail": {"files": 1}, **extra},
            )
        )["event_id"]

    first = send()
    assert send() == first == send(detail={"files": 2}), "whatever comes later under the same number"
    rows = cf.sql("select event_id, detail from sandbox_audit_event where session_id = %s", session)
    assert rows == [{"event_id": first, "detail": {"files": 1}}]
    trail = cf.sql("select 1 from audit_event where stream = 'sandbox_audit_event' and record_id = %s", first)
    assert len(trail) == 1, "nothing is added to the audit trail either"

    assert send(session_id=cf.uid("pys_new")) != first and send(source_event_id=8) != first
    assert send(source_event_id=None) != send(source_event_id=None)
    assert record(cf, root, source_event_id=0).status_code == 422


def test_a_sandbox_event_keeps_the_time_it_happened(cf, world):
    comp = cf.principal("comp", is_compliance=True)
    root = lead(cf, world)
    kid = child(cf, world, root)
    early, late = "2026-01-02T03:04:05.678901+00:00", "2026-01-02T05:04:05+02:00"
    session = {"session_id": cf.uid("pys"), "sandbox_id": cf.uid("sbx")}

    now = ok(record(cf, kid, "sandbox.stopped", source_event_id=3, **session))["event_id"]
    second = ok(record(cf, kid, "sandbox.created", source_event_id=2, occurred_at=early, **session))[
        "event_id"
    ]
    first = ok(record(cf, root, "session.opened", source_event_id=1, occurred_at=late, **session))["event_id"]
    again = {"source_event_id": 1, "occurred_at": "2026-02-02T00:00:00Z", **session}
    assert ok(record(cf, root, "session.opened", **again))["event_id"] == first

    rows = {
        r["event_id"]: r for r in cf.sql("select * from sandbox_audit_event where root_task_id = %s", root)
    }
    assert rows[second]["occurred_at"] == datetime.fromisoformat(early)
    assert rows[first]["occurred_at"] == datetime.fromisoformat(late), "the first report counts"
    assert rows[first]["created_at"] > rows[first]["occurred_at"]
    assert rows[now]["occurred_at"] == rows[now]["created_at"], "without a time it is now"

    details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))["sandbox_events"]
    assert [e["event_id"] for e in details] == [first, second, now], "in the order it happened"
    assert all(e["occurred_at"] and e["created_at"] for e in details)
    nodes = {
        n["id"]: n
        for n in ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "task_id": root}))["nodes"]
    }
    for node in (f"session:{session['session_id']}", f"sandbox:{session['sandbox_id']}"):
        assert datetime.fromisoformat(nodes[node]["occurred_at"]) == rows[first]["occurred_at"]
    (event,) = ok(cf.s.get("/v1/audit/events", params={"actor": comp, "record_id": first}))["events"]
    assert datetime.fromisoformat(event["record"]["occurred_at"]) == rows[first]["occurred_at"]

    assert record(cf, root, occurred_at="2026-01-02T03:04:05").status_code == 422, "a time needs a zone"


def test_sandbox_events_of_the_same_moment_keep_the_order_of_their_numbers(cf, world):
    root, when = lead(cf, world), "2026-01-02T03:04:05Z"
    session = cf.uid("pys")
    made = {}
    for number in (None, 3, 10, 1, 2):
        made[number] = ok(
            record(
                cf,
                root,
                session_id=session,
                sandbox_id=f"{session}_{number}",
                source_event_id=number,
                occurred_at=when,
            )
        )["event_id"]
    expected = [1, 2, 3, 10, None]

    details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))["sandbox_events"]
    assert [e["event_id"] for e in details] == [made[n] for n in expected]
    nodes = ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "task_id": root}))["nodes"]
    assert [n["id"] for n in nodes if n["kind"] == "sandbox"] == [f"sandbox:{session}_{n}" for n in expected]


def test_a_database_from_before_occurred_at_is_brought_up_to_date(cf):
    migrations = resources.files("conclave_db").joinpath("migrations")
    fix = migrations.joinpath("0039_sandbox_audit_occurred_at.sql").read_text()

    def shape(conn, schema):
        columns = conn.execute(
            """select column_name, data_type, is_nullable, column_default from information_schema.columns
               where table_schema = %s and table_name = 'sandbox_audit_event'""",
            (schema,),
        ).fetchall()
        indexes = conn.execute(
            "select indexname, replace(indexdef, schemaname || '.', '') as def from pg_indexes"
            " where schemaname = %s and tablename = 'sandbox_audit_event'",
            (schema,),
        ).fetchall()
        return {r["column_name"]: r for r in columns}, {r["indexname"]: r["def"] for r in indexes}

    old = cf.uid("before")
    with cf.tx() as conn:
        fresh = shape(conn, "public")
        conn.execute(fix)
        assert shape(conn, "public") == fresh, "nothing to do where 0038 made it"

        conn.execute(f"create schema {old}")
        conn.execute(f"set local search_path to {old}")
        conn.execute(
            """create table sandbox_audit_event (
                 event_id text primary key, space_id text not null, root_task_id text not null, source_event_id bigint,
                 created_at timestamptz not null default now())"""
        )
        conn.execute(
            "create index sandbox_audit_event_root_idx on sandbox_audit_event (root_task_id, created_at)"
        )
        conn.execute(
            "insert into sandbox_audit_event (event_id, space_id, root_task_id) values ('e1', 's', 't')"
        )
        for _ in range(2):
            conn.execute(fix)
            columns, indexes = shape(conn, old)
            assert columns["occurred_at"] == fresh[0]["occurred_at"]
            name = "sandbox_audit_event_root_occurred_idx"
            assert indexes[name] == fresh[1][name] and "(root_task_id, occurred_at)" in indexes[name]
            assert "sandbox_audit_event_root_idx" not in indexes
        assert conn.execute("select occurred_at from sandbox_audit_event").fetchone()["occurred_at"]
        conn.rollback()


def test_a_sandbox_event_sent_twice_at_once_is_kept_once(cf, world):
    root, session = lead(cf, world), cf.uid("pys")
    got: list = []
    threads = [
        threading.Thread(
            target=lambda: got.append(ok(record(cf, root, session_id=session, source_event_id=1))["event_id"])
        )
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(got) == 8 and len(set(got)) == 1
    assert len(cf.sql("select 1 from sandbox_audit_event where session_id = %s", session)) == 1


def test_sandbox_events_must_be_well_formed(cf, world):
    root = lead(cf, world)
    assert record(cf, "t_none").status_code == 404
    assert record(cf, root, "Something else").status_code == 422
    assert record(cf, root, session_kind="other").status_code == 422
    assert record(cf, root, detail={"x": "y" * 5000}).status_code == 422
    assert record(cf, root, detail={"x": "a\x00b"}).status_code == 400
    assert record(cf, root, sandbox_id="a\x00b").status_code == 400


def test_only_the_sandbox_service_records_sandbox_events(cf, world, monkeypatch):
    import conclave_service
    from conclave_db.service_auth import ServiceIdentity

    root = lead(cf, world)
    monkeypatch.setattr(conclave_service._auth, "mode", "k8s")
    for (namespace, name), expected in {
        ("data", "conclave-data"): 403,
        ("sandbox", "conclave-sandbox-mcp"): 200,
    }.items():
        who = ServiceIdentity(name=name, namespace=namespace)
        monkeypatch.setattr(conclave_service._auth, "verify", lambda *_, who=who: who)
        assert record(cf, root).status_code == expected


def test_compliance_sees_sandbox_events_without_their_details(cf, world):
    comp = cf.principal("comp", is_compliance=True)
    root = lead(cf, world)
    made = ok(record(cf, root, "sandbox.seeded", detail={"paths": ["DEAL_CODENAME.xlsx"]}))
    r = ok(cf.s.get("/v1/audit/events", params={"actor": comp, "record_id": made["event_id"]}))
    (event,) = r["events"]
    assert event["record"]["event_kind"] == "sandbox.seeded" and event["record"]["task_id"] == root
    assert "detail" not in event["record"] and "DEAL_CODENAME" not in str(r)


def test_details_and_lineage_show_the_sandboxes_of_a_run(cf, world):
    root = lead(cf, world)
    kid = child(cf, world, root)
    ok(record(cf, root, "session.opened", session_id="pys_lead", session_kind="conversation"))
    ok(
        record(
            cf,
            root,
            "sandbox.created",
            session_id="pys_lead",
            session_kind="conversation",
            sandbox_id="sbx_lead",
        )
    )
    ok(record(cf, kid, "session.opened", session_id="pys_kid"))
    ok(
        record(
            cf,
            kid,
            "sandbox.seeded",
            session_id="pys_kid",
            sandbox_id="sbx_kid",
            parent_session_id="pys_lead",
        )
    )
    ok(record(cf, lead(cf, world), session_id="pys_other", sandbox_id="sbx_other"))

    details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))
    seen = [(e["task_id"], e["event_kind"], e["session_id"]) for e in details["sandbox_events"]]
    assert seen == [
        (root, "session.opened", "pys_lead"),
        (root, "sandbox.created", "pys_lead"),
        (kid, "session.opened", "pys_kid"),
        (kid, "sandbox.seeded", "pys_kid"),
    ]

    message = ok(deliver(cf, root))["message_id"]
    got = ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "message_id": message}))
    nodes = {n["id"]: n["kind"] for n in got["nodes"]}
    assert nodes["session:pys_lead"] == nodes["session:pys_kid"] == "sandbox_session"
    assert nodes["sandbox:sbx_kid"] == "sandbox" and "sandbox:sbx_other" not in nodes
    edges = [(e["from"], e["to"], e["relation"]) for e in got["edges"]]
    for edge in [
        (f"task:{kid}", "session:pys_kid", "used_session"),
        (f"task:{kid}", "sandbox:sbx_kid", "ran_in"),
        ("session:pys_lead", "session:pys_kid", "seeded"),
    ]:
        assert edges.count(edge) == 1
