from __future__ import annotations

import threading
import time
from contextlib import contextmanager

import pytest

from tests.agents.subagents.helpers import approval, ask, background, child, deliver, lead, status
from tests.conftest import ok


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
    from session_svc.tasks.creation.creating import create_task_in_tx
    from session_svc.tasks.creation.new_task import NewTask

    root = lead(cf, world)
    with cf.tx() as conn:
        kid = create_task_in_tx(conn, NewTask(agent_role=world["role"], parent_task_id=root))["task_id"]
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
