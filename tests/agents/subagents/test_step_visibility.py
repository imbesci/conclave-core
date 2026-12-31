from __future__ import annotations

import asyncio
import json
import os
import time

import psycopg

from tests.agents.subagents.helpers import approval, ask, child, draft, heard, lead, status, step, stream
from tests.conftest import ok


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
