"""What fires is run: launches wait out busy rooms and passing errors, schedules don't catch up on a pause, and runs
that lost their workflow end soon."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from conftest import ok
from fastapi import HTTPException
from test_autonomous_workflows import _run_claim, _wf, wf_env  # noqa: F401


@pytest.fixture()
def env(wf_env):  # noqa: F811
    s, cf = wf_env["s"], wf_env["cf"]
    cf.sql("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
    cf.sql("update task set status = 'cancelled' where status = 'running'")
    cf.sql("update bus_event set dispatched = true where not dispatched")
    cf.sql("update workflow_trigger set enabled = false")
    return s, cf, wf_env["div_space_id"]


def dispatch(cf) -> int:
    from session_svc.event_bus import dispatch_event_bus

    with cf.tx() as conn:
        return dispatch_event_bus(conn)


def workflow(s, room, *triggers, **kw) -> str:
    return _wf(s, name=f"Flow {datetime.now(UTC).timestamp()}", scope="division", division_id="div_wf", space_id=room,
               triggers=list(triggers), **kw)["workflow_id"]


def runs(s, wf_id) -> list[dict]:
    return ok(s.get(f"/v1/workflows/{wf_id}/runs", params={"viewer": "wf_admin"}))


CRON = {"kind": "cron", "cron_expr": "0 9 * * *", "timezone": "UTC"}
EVENT = {"kind": "event", "event_pattern": "deal.signed"}


def fire_cron(cf, wf_id) -> None:
    cf.sql("update workflow_trigger set next_run_at = now() - interval '1 minute' where workflow_id = %s", wf_id)


def emit(cf, room, ref: str) -> None:
    cf.sql(
        """insert into bus_event (bus_event_id, source_id, event_type, subject_ref, space_id, trust_level, idempotency_key)
           values (%s, 'internal', 'deal.signed', 'x', %s, 'internal_verified', %s)""",
        f"bev_{ref}", room, ref,
    )


def broken_launch(monkeypatch, error: Exception):
    import session_svc.workflows_api as api

    real = api.launch_workflow_run

    def fail(*a, **kw):
        raise error

    monkeypatch.setattr(api, "launch_workflow_run", fail)
    return lambda: monkeypatch.setattr(api, "launch_workflow_run", real)


def test_a_workflow_waits_for_its_place_in_a_busy_room(env):
    s, _, room = env
    busy = [_run_claim(s, workflow(s, room))[1] for _ in range(3)]
    fourth, fifth = workflow(s, room), workflow(s, room)
    for wf_id in (fourth, fifth):
        ok(s.post(f"/v1/workflows/{wf_id}/run", json={"actor": "wf_admin"}))
    assert ok(s.post("/v1/launches/claim", json={"limit": 10})) == []
    assert [runs(s, w)[0]["status"] for w in (fourth, fifth)] == ["queued", "queued"]
    ok(s.post(f"/v1/tasks/{busy[0]}/status", json={"status": "failed"}))
    sixth = workflow(s, room)
    ok(s.post(f"/v1/workflows/{sixth}/run", json={"actor": "wf_admin"}))
    assert len(ok(s.post("/v1/launches/claim", json={"limit": 10}))) == 1
    assert [runs(s, w)[0]["status"] for w in (fourth, fifth, sixth)] == ["running", "queued", "queued"], "first come, first served"


def test_a_workflow_that_could_not_start_runs_once_temporal_is_back(env):
    s, cf, room = env
    wf_id = workflow(s, room)
    run, first = _run_claim(s, wf_id)
    assert ok(s.post(f"/v1/launches/{run['launch_id']}/failed", json={"error": "temporal is down"}))["retry"] is True
    cf.sql("update agent_launch set not_before = now() where launch_id = %s", run["launch_id"])
    assert ok(s.post("/v1/launches/claim", json={"limit": 10, "queued": False})) == [], "not while Temporal is away"
    assert (runs(s, wf_id)[0]["status"], runs(s, wf_id)[0]["task_id"]) == ("queued", None)
    cf.sql("update agent_launch set not_before = now() where launch_id = %s", run["launch_id"])
    (again,) = ok(s.post("/v1/launches/claim", json={"limit": 10}))
    assert again["launch_id"] == run["launch_id"] and again["task_id"] != first
    assert (runs(s, wf_id)[0]["status"], runs(s, wf_id)[0]["task_id"]) == ("running", again["task_id"])


@pytest.mark.parametrize("trigger", [CRON, EVENT], ids=["cron", "event"])
def test_a_trigger_that_met_a_passing_error_is_tried_again(env, monkeypatch, trigger):
    s, cf, room = env
    wf_id = workflow(s, room, trigger)
    fire_cron(cf, wf_id) if trigger is CRON else emit(cf, room, wf_id)
    mend = broken_launch(monkeypatch, psycopg.errors.LockNotAvailable("busy"))
    assert dispatch(cf) == 0 and runs(s, wf_id) == []
    for n in range(2, 4):
        cf.sql("update workflow_trigger_batch set due_at = now()")
        assert dispatch(cf) == 0
        assert cf.sql("select attempts from workflow_trigger_batch")[0]["attempts"] == n
    mend()
    assert dispatch(cf) == 0, "not before its time"
    cf.sql("update workflow_trigger_batch set due_at = now()")
    assert dispatch(cf) == 1
    (run,) = runs(s, wf_id)
    assert (run["status"], run["trigger_kind"], len(run["event_ids"])) == ("queued", trigger["kind"], trigger is EVENT)
    assert cf.sql("select 1 from workflow_trigger_batch") == []


def test_an_error_that_lasts_is_shown_as_a_failed_run(env, monkeypatch):
    s, cf, room = env
    gone, stuck = workflow(s, room, EVENT), workflow(s, room, CRON)
    emit(cf, room, gone)
    broken_launch(monkeypatch, HTTPException(409, "target space is unavailable or archived"))
    dispatch(cf)
    assert [(r["status"], r["error"]) for r in runs(s, gone)] == [("failed", "target space is unavailable or archived")]
    assert cf.sql("select 1 from workflow_trigger_batch") == []
    broken_launch(monkeypatch, RuntimeError("bug"))
    fire_cron(cf, stuck)
    dispatch(cf)
    cf.sql("update workflow_trigger_batch set due_at = now(), attempts = 19")
    dispatch(cf)
    assert [r["status"] for r in runs(s, stuck)] == ["failed"]
    assert cf.sql("select 1 from workflow_trigger_batch") == []


def test_a_resumed_workflow_waits_for_its_next_time(env):
    s, cf, room = env
    wf_id = workflow(s, room, CRON)

    def switch(on: bool) -> None:
        ok(s.patch(f"/v1/workflows/{wf_id}", json={"actor": "wf_admin", "enabled": on}))

    switch(False)
    cf.sql("update workflow_trigger set next_run_at = now() - interval '3 weeks' where workflow_id = %s", wf_id)
    switch(True)
    assert dispatch(cf) == 0 and runs(s, wf_id) == []
    due = cf.sql("select next_run_at from workflow_trigger where workflow_id = %s", wf_id)[0]["next_run_at"]
    assert datetime.now(UTC) < due <= datetime.now(UTC) + timedelta(days=1) and due.astimezone(UTC).hour == 9
    # Saving "on" again while it is on doesn't skip a time that is due.
    fire_cron(cf, wf_id)
    switch(True)
    assert dispatch(cf) == 1


def test_schedules_pass_while_workflows_are_switched_off(env, monkeypatch):
    from session_svc import features
    from session_svc.app import db
    from session_svc.jobs import run_job

    s, cf, room = env
    wf_id = workflow(s, room, CRON)
    fire_cron(cf, wf_id)
    with monkeypatch.context() as m:
        m.setattr(features, "is_firm_feature_enabled", lambda *a, **kw: False)
        run_job(db, "event-bus-dispatch")
    run_job(db, "event-bus-dispatch")
    assert runs(s, wf_id) == []


def test_events_pass_while_workflows_are_switched_off(env, monkeypatch):
    from session_svc import event_bus, events, features
    from session_svc.app import db
    from session_svc.jobs import run_job

    s, cf, room = env
    wf_id = workflow(s, room, EVENT)
    run_job(db, "event-bus-dispatch")
    emit(cf, room, f"off_{wf_id}")
    with cf.tx() as conn:
        events.emit(conn, next(iter(event_bus._BRIDGED_DOMAIN_KINDS)), space_id=room, ref_id=f"off_{wf_id}")
    trigger = cf.sql("select trigger_id from workflow_trigger where workflow_id = %s", wf_id)[0]["trigger_id"]
    cf.sql("insert into workflow_trigger_batch (trigger_id, due_at) values (%s, now() + interval '1 minute')", trigger)
    with monkeypatch.context() as m:
        m.setattr(features, "is_firm_feature_enabled", lambda *a, **kw: False)
        run_job(db, "event-bus-dispatch")
    assert cf.sql("select 1 from workflow_trigger_batch") == []
    run_job(db, "event-bus-dispatch")
    assert runs(s, wf_id) == []
    assert cf.sql("select 1 from bus_event where subject_ref = %s", f"off_{wf_id}") == []
    emit(cf, room, f"on_{wf_id}")
    run_job(db, "event-bus-dispatch")
    assert len(runs(s, wf_id)) == 1


def test_runs_whose_workflow_is_gone_are_found_and_ended(env):
    s, cf, room = env
    run, lost = _run_claim(s, workflow(s, room))
    asked = lambda: ok(s.post("/v1/tasks/at-work", json={}))["task_ids"]
    cf.sql("update task set created_at = now() - interval '11 minutes' where task_id = %s", lost)
    assert lost not in asked(), "its launch is still being handed out"
    assert ok(s.post("/v1/tasks/lost", json={"task_ids": [lost]})) == {"ended": []}
    ok(s.post(f"/v1/launches/{run['launch_id']}/started"))
    _, fresh = _run_claim(s, workflow(s, room))
    assert lost in asked() and fresh not in asked()
    assert ok(s.post("/v1/tasks/at-work", json={"after": lost}))["task_ids"] == []
    assert ok(s.post("/v1/tasks/lost", json={"task_ids": [lost, fresh, "t_unknown"]})) == {"ended": [lost]}
    assert [ok(s.get(f"/v1/tasks/{t}"))["status"] for t in (lost, fresh)] == ["failed", "running"]
    assert ok(s.post("/v1/tasks/lost", json={"task_ids": [lost]})) == {"ended": []}
    assert cf.sql("select status from workflow_run where run_id = %s", run["run_id"])[0]["status"] == "failed"


def test_the_live_relay_survives_a_failed_sign_in():
    from session_svc.live import LiveHub

    hub, calls, again = LiveHub(), [], threading.Event()

    def connect():
        calls.append(1)
        if len(calls) > 1:
            again.set()
        raise RuntimeError("Unable to load AWS credentials")

    hub.start_pg_listener(connect)
    try:
        assert again.wait(5)
    finally:
        hub.stop()
