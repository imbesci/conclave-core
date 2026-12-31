"""What fires is run: launches wait out busy rooms and passing errors, schedules don't catch up on a pause, and runs
that lost their workflow end soon."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from fastapi import HTTPException

from tests.automation.workflows.conftest import wf_env
from tests.automation.workflows.helpers import _run_claim, _wf
from tests.conftest import ok


@pytest.fixture()
def env(wf_env):
    s, cf = wf_env["s"], wf_env["cf"]
    cf.sql("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
    cf.sql("update task set status = 'cancelled' where status = 'running'")
    pass_over(cf)
    cf.sql("update workflow_trigger set enabled = false")
    return s, cf, wf_env["div_space_id"]


def pass_over(cf) -> None:
    """Whatever happened so far is behind the dispatcher, and nothing waits to be tried again."""
    from session_svc.automation.event_bus.dispatching import _pass_over_events

    with cf.tx() as conn:
        _pass_over_events(conn)


def dispatch(cf) -> int:
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus

    with cf.tx() as conn:
        return dispatch_event_bus(conn)


def workflow(s, room, *triggers, **kw) -> str:
    return _wf(
        s,
        name=f"Flow {datetime.now(UTC).timestamp()}",
        scope="division",
        division_id="div_wf",
        space_id=room,
        triggers=list(triggers),
        **kw,
    )["workflow_id"]


def runs(s, wf_id) -> list[dict]:
    return ok(s.get(f"/v1/workflows/{wf_id}/runs", params={"viewer": "wf_admin"}))


CRON = {"kind": "cron", "cron_expr": "0 9 * * *", "timezone": "UTC"}
EVENT = {"kind": "event", "event_pattern": "deal.signed"}


def fire_cron(cf, wf_id) -> None:
    cf.sql(
        "update workflow_trigger set next_run_at = now() - interval '1 minute' where workflow_id = %s", wf_id
    )


def emit(cf, room, ref: str) -> None:
    """A clean workflow's agent says that a deal was signed."""
    cf.sql(
        """insert into domain_event (kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, trust_level,
                                     idempotency_key)
           values ('bus.external', %s, 'agent', 'deal.signed', 'x', %s, 'internal_verified', %s)""",
        f"bev_{ref}",
        room,
        ref,
    )


def waiting(cf) -> list[dict]:
    return cf.sql("select event_id, status from domain_event_failure where consumer = 'workflow-dispatcher'")


def broken_launch(monkeypatch, error: Exception):
    from session_svc.automation.workflows import runs
    from session_svc.automation.workflows.routes import running

    real = runs.launch_workflow_run

    def patch(replacement):
        for module in (runs, running):
            monkeypatch.setattr(module, "launch_workflow_run", replacement)

    def fail(*a, **kw):
        raise error

    patch(fail)
    return lambda: patch(real)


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
    assert [runs(s, w)[0]["status"] for w in (fourth, fifth, sixth)] == ["running", "queued", "queued"], (
        "first come, first served"
    )


def test_a_workflow_that_could_not_start_runs_once_temporal_is_back(env):
    s, cf, room = env
    wf_id = workflow(s, room)
    run, first = _run_claim(s, wf_id)
    assert (
        ok(s.post(f"/v1/launches/{run['launch_id']}/failed", json={"error": "temporal is down"}))["retry"]
        is True
    )
    cf.sql("update agent_launch set not_before = now() where launch_id = %s", run["launch_id"])
    assert ok(s.post("/v1/launches/claim", json={"limit": 10, "queued": False})) == [], (
        "not while Temporal is away"
    )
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
        cf.sql("update workflow_trigger set batch_due_at = now() where batch_due_at is not null")
        assert dispatch(cf) == 0
        assert (
            cf.sql("select batch_attempts from workflow_trigger where batch_due_at is not null")[0][
                "batch_attempts"
            ]
            == n
        )
    mend()
    assert dispatch(cf) == 0, "not before its time"
    cf.sql("update workflow_trigger set batch_due_at = now() where batch_due_at is not null")
    assert dispatch(cf) == 1
    (run,) = runs(s, wf_id)
    assert (run["status"], run["trigger_kind"], len(run["event_ids"])) == (
        "queued",
        trigger["kind"],
        trigger is EVENT,
    )
    assert cf.sql("select 1 from workflow_trigger where batch_due_at is not null") == []


def test_an_error_that_lasts_is_shown_as_a_failed_run(env, monkeypatch):
    s, cf, room = env
    gone, stuck = workflow(s, room, EVENT), workflow(s, room, CRON)
    emit(cf, room, gone)
    broken_launch(monkeypatch, HTTPException(409, "target space is unavailable or archived"))
    dispatch(cf)
    assert [(r["status"], r["error"]) for r in runs(s, gone)] == [
        ("failed", "target space is unavailable or archived")
    ]
    assert cf.sql("select 1 from workflow_trigger where batch_due_at is not null") == []
    broken_launch(monkeypatch, RuntimeError("bug"))
    fire_cron(cf, stuck)
    dispatch(cf)
    cf.sql(
        "update workflow_trigger set batch_due_at = now(), batch_attempts = 19 where batch_due_at is not null"
    )
    dispatch(cf)
    assert [r["status"] for r in runs(s, stuck)] == ["failed"]
    assert cf.sql("select 1 from workflow_trigger where batch_due_at is not null") == []


def test_a_resumed_workflow_waits_for_its_next_time(env):
    s, cf, room = env
    wf_id = workflow(s, room, CRON)

    def switch(on: bool) -> None:
        ok(s.patch(f"/v1/workflows/{wf_id}", json={"actor": "wf_admin", "enabled": on}))

    switch(False)
    cf.sql(
        "update workflow_trigger set next_run_at = now() - interval '3 weeks' where workflow_id = %s", wf_id
    )
    switch(True)
    assert dispatch(cf) == 0 and runs(s, wf_id) == []
    due = cf.sql("select next_run_at from workflow_trigger where workflow_id = %s", wf_id)[0]["next_run_at"]
    assert datetime.now(UTC) < due <= datetime.now(UTC) + timedelta(days=1) and due.astimezone(UTC).hour == 9
    fire_cron(cf, wf_id)
    switch(True)
    assert dispatch(cf) == 1


def test_schedules_pass_while_workflows_are_switched_off(env, monkeypatch):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job
    from session_svc.features import evaluation

    s, cf, room = env
    wf_id = workflow(s, room, CRON)
    fire_cron(cf, wf_id)
    with monkeypatch.context() as m:
        m.setattr(evaluation, "is_firm_feature_enabled", lambda *a, **kw: False)
        run_job(db, "event-bus-dispatch")
    run_job(db, "event-bus-dispatch")
    assert runs(s, wf_id) == []


def test_events_pass_while_workflows_are_switched_off(env, monkeypatch):
    from session_svc.app import db
    from session_svc.automation.event_bus import dispatching
    from session_svc.automation.events import draining, emitting
    from session_svc.automation.jobs import run_job
    from session_svc.features import evaluation

    s, cf, room = env
    wf_id = workflow(s, room, EVENT, {"kind": "event", "event_pattern": "data.changed"})
    run_job(db, "event-bus-dispatch")
    emit(cf, room, f"off_{wf_id}")
    with cf.tx() as conn:
        ours = emitting.emit(conn, "data.changed", space_id=room, ref_id=f"off_{wf_id}")
        tried = emitting.emit(conn, "data.changed", space_id=room, ref_id=f"tried_{wf_id}")
        draining.record_failure(conn, dispatching.DISPATCHER, tried, RuntimeError("busy"))
        conn.execute("update domain_event_failure set next_try_at = now() where event_id = %s", (tried,))
    trigger = cf.sql("select trigger_id from workflow_trigger where workflow_id = %s", wf_id)[0]["trigger_id"]
    cf.sql(
        "update workflow_trigger set batch_due_at = now() + interval '1 minute' where trigger_id = %s",
        trigger,
    )
    assert [w["event_id"] for w in waiting(cf)] == [tried]
    with monkeypatch.context() as m:
        m.setattr(evaluation, "is_firm_feature_enabled", lambda *a, **kw: False)
        run_job(db, "event-bus-dispatch")
    assert cf.sql("select 1 from workflow_trigger where batch_due_at is not null") == []
    assert waiting(cf) == []
    run_job(db, "event-bus-dispatch")
    assert runs(s, wf_id) == []
    assert (
        cf.sql("select bus_event_id from domain_event where event_id = any(%s)", [ours, tried])
        == [{"bus_event_id": None}] * 2
    )
    listed = {
        e["subject_ref"]: e for e in ok(s.get("/v1/bus-events", params={"viewer": "wf_admin", "limit": 100}))
    }
    assert listed[f"off_{wf_id}"]["dispatched"] is True, (
        "it is behind the dispatcher, so it will not fire later either"
    )
    with cf.tx() as conn:
        back_on = emitting.emit(conn, "data.changed", space_id=room, ref_id=f"on_{wf_id}")
    run_job(db, "event-bus-dispatch")
    (run,) = runs(s, wf_id)
    assert cf.sql("select event_id from domain_event where bus_event_id = any(%s)", run["event_ids"]) == [
        {"event_id": back_on}
    ]


def test_an_event_that_failed_is_tried_again_and_holds_up_no_other(env, monkeypatch):
    from session_svc.automation.event_bus import dispatching, launching

    s, cf, room = env
    wf_id = workflow(s, room, {**EVENT, "concurrency_mode": "queue"})
    emit(cf, room, f"bad_{wf_id}")
    emit(cf, room, f"good_{wf_id}")
    real = launching._can_trigger_fire_for_event

    def fussy(conn, trig, wf, ev):
        if ev["bus_event_id"] == f"bev_bad_{wf_id}":
            raise RuntimeError("this one cannot be read just now")
        return real(conn, trig, wf, ev)

    with monkeypatch.context() as m:
        m.setattr(dispatching, "_can_trigger_fire_for_event", fussy)
        assert dispatch(cf) == 1
    assert [r["event_ids"] for r in runs(s, wf_id)] == [[f"bev_good_{wf_id}"]]
    assert [w["status"] for w in waiting(cf)] == ["retry"]
    listed = {
        e["bus_event_id"]: e["dispatched"]
        for e in ok(s.get("/v1/bus-events", params={"viewer": "wf_admin", "limit": 100}))
    }
    assert (listed[f"bev_bad_{wf_id}"], listed[f"bev_good_{wf_id}"]) == (False, True)
    assert dispatch(cf) == 0, "not before its time"
    cf.sql("update domain_event_failure set next_try_at = now() where consumer = 'workflow-dispatcher'")
    assert dispatch(cf) == 1
    assert sorted(r["event_ids"][0] for r in runs(s, wf_id)) == sorted(
        [f"bev_bad_{wf_id}", f"bev_good_{wf_id}"]
    )
    assert waiting(cf) == []
    assert dispatch(cf) == 0, "each event fires once"


def test_events_a_run_names_are_kept_and_the_rest_go_after_thirty_days(env):
    from session_svc.automation.events import emitting, pruning

    s, cf, room = env
    wf_id = workflow(s, room, {"kind": "event", "event_pattern": "document.added"})
    with cf.tx() as conn:
        matched = emitting.emit(conn, "document.added", space_id=room, ref_id=f"kept_{wf_id}")
        routine = emitting.emit(conn, "document.changed", space_id=room, ref_id=f"gone_{wf_id}")
        other = emitting.emit(conn, "task.finished", space_id=room, ref_id=f"gone_too_{wf_id}")
    emit(cf, room, f"kept_{wf_id}")
    assert dispatch(cf) == 1
    (run,) = runs(s, wf_id)
    named = cf.sql(
        "select event_id, bus_event_id from domain_event where bus_event_id = any(%s)", run["event_ids"]
    )
    assert [n["event_id"] for n in named] == [matched] and run["event_ids"][0].startswith("bev_")
    cf.sql(
        "update domain_event set created_at = now() - interval '31 days' where ref_id like %s or bus_event_id = %s",
        f"%{wf_id}",
        f"bev_kept_{wf_id}",
    )
    with cf.tx() as conn:
        pruning.prune(conn)
    left = cf.sql("select event_id from domain_event where event_id = any(%s)", [matched, routine, other])
    assert [r["event_id"] for r in left] == [matched]
    assert cf.sql("select 1 from domain_event where bus_event_id = %s", f"bev_kept_{wf_id}"), (
        "what came from outside is kept"
    )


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
    from session_svc.live.hub.live_hub import LiveHub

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
