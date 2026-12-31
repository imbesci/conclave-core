from __future__ import annotations

import pytest

from tests.agents.subagents.helpers import background, child, draft, lead, mint, status, step
from tests.conftest import ok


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
