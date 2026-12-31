from __future__ import annotations

from datetime import datetime

import pytest

from tests.agents.subagents.helpers import approval, ask, child, draft, heard, lead, status, step, stream
from tests.conftest import ok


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
