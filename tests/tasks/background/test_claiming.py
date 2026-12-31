from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager

import psycopg
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from tests.conftest import CoreFactory, ok
from tests.tasks.background.helpers import _claim_all, _enqueue, _enqueue_in, _finish_all, _post_result


def _cancel_bg(tx):
    with tx() as conn:
        conn.execute(
            "update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')"
        )
        conn.execute(
            "update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'"
        )


def _due_failure(f: CoreFactory, ref_id: str, consumer: str = "launch-outcomes") -> None:
    f.sql(
        "update domain_event_failure f set next_try_at = now() from domain_event e where f.event_id = e.event_id and f.consumer = %s and e.ref_id = %s",
        consumer,
        ref_id,
    )


def _failure_row(f: CoreFactory, ref_id: str, consumer: str = "launch-outcomes"):
    rows = f.sql(
        """select f.attempts, f.status, extract(epoch from (f.next_try_at - f.updated_at)) as delay
           from domain_event_failure f join domain_event e using (event_id)
           where f.consumer = %s and e.ref_id = %s""",
        consumer,
        ref_id,
    )
    return rows[0] if rows else None


def _enqueue_and_claim(s, tx, world, ref, **kw):
    lid = _enqueue(tx, world, ref, **kw)
    (c,) = _claim_all(s, limit=10)
    assert c["launch_id"] == lid
    return c


def _run_threads(n, fn, timeout=10):
    threads = [threading.Thread(target=fn, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout)


def test_cancelled_launch_never_restarts_after_failed_started_or_stale_reclaim(apps, world, tx):
    from session_svc.tasks.launches.queueing import cancel_runs

    s, f = apps["session"], world["f"]
    _cancel_bg(tx)

    ref_a = f"stopped_{uuid.uuid4().hex[:6]}"
    lid_a = _enqueue(tx, world, ref_a)
    mine_a = next(c for c in _claim_all(s) if c["launch_id"] == lid_a)
    with tx() as conn:
        assert cancel_runs(conn, purpose_ref=ref_a) == [mine_a["task_id"]]
    assert ok(s.post(f"/v1/launches/{lid_a}/failed", json={"error": "temporal start timeout"})) == {
        "ok": False,
        "retry": False,
    }
    assert ok(s.post(f"/v1/launches/{lid_a}/started")) == {"ok": False}
    f.sql(
        "update agent_launch set not_before = now() - interval '1 second', claimed_at = now() - interval '10 minutes' where launch_id = %s",
        lid_a,
    )
    assert [c for c in _claim_all(s) if c["launch_id"] == lid_a] == []

    def _direct_cancel(prefix: str) -> str:
        lid = _enqueue(tx, world, f"{prefix}_{uuid.uuid4().hex[:6]}")
        mine = next(c for c in _claim_all(s) if c["launch_id"] == lid)
        f.sql("update task set status = 'cancelled', ended_at = now() where task_id = %s", mine["task_id"])
        return lid

    lid_b = _direct_cancel("direct_cancel")
    assert ok(s.post(f"/v1/launches/{lid_b}/failed", json={"error": "workflow failed"})) == {
        "ok": False,
        "retry": False,
    }
    assert f.sql("select status from agent_launch where launch_id = %s", lid_b)[0]["status"] == "cancelled"
    assert [c for c in _claim_all(s) if c["launch_id"] == lid_b] == []

    lid_c = _direct_cancel("direct_started")
    assert ok(s.post(f"/v1/launches/{lid_c}/started")) == {"ok": False}


def test_concurrent_claims_enforce_group_limit_and_global_ceiling(apps, world, tx, monkeypatch):
    from session_svc import app as session_app_mod

    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}

    gkey = f"glim_{uuid.uuid4().hex[:6]}"
    _cancel_bg(tx)
    lids = {_enqueue(tx, world, f"{gkey}_{i}", group_key=gkey, group_limit=1) for i in range(4)}

    barrier = threading.Barrier(2, timeout=0.5)
    orig_tx = session_app_mod.db.tx

    @contextmanager
    def _synced_tx():
        with orig_tx() as conn:
            yield conn
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass

    got: list[list[dict]] = [[], []]
    session_app_mod.db.tx = _synced_tx
    try:

        def _replica(idx: int):
            with TestClient(session_app_mod.app, headers=headers) as cli:
                got[idx] = _claim_all(cli, limit=1)

        _run_threads(2, _replica)
    finally:
        session_app_mod.db.tx = orig_tx

    gkey_claims = [c for batch in got for c in batch if c["launch_id"] in lids]
    assert len(gkey_claims) == 1, f"Expected 1 claim for group_limit=1, got {len(gkey_claims)}: {gkey_claims}"

    monkeypatch.setenv("CONCLAVE_BACKGROUND_MAX_RUNS", "3")
    _cancel_bg(tx)
    tag = uuid.uuid4().hex[:6]
    all_lids = {
        _enqueue(tx, world, f"ceil_{tag}_{g}_{j}", group_key=f"cg_{tag}_{g}", group_limit=2)
        for g in range(6)
        for j in range(3)
    }

    start_gate = threading.Barrier(6, timeout=5)
    batches: list[list[dict]] = [[] for _ in range(6)]

    def _racer(idx: int):
        with TestClient(session_app_mod.app, headers=headers) as cli:
            start_gate.wait()
            batches[idx] = _claim_all(cli, limit=4)

    _run_threads(6, _racer, timeout=15)

    claimed = [c for b in batches for c in b if c["launch_id"] in all_lids]
    assert len(claimed) == 3, f"Expected exactly ceiling=3 claims across 6 replicas, got {len(claimed)}"
    assert len({c["launch_id"] for c in claimed}) == 3


def test_busy_or_locked_group_does_not_block_other_groups(apps, world, tx):
    s, f = apps["session"], world["f"]
    _cancel_bg(tx)

    tag = uuid.uuid4().hex[:6]
    a_first = _enqueue(tx, world, f"busy_a0_{tag}", group_key=f"busy_a_{tag}", group_limit=1)
    assert [c["launch_id"] for c in _claim_all(s, limit=1)] == [a_first]
    with tx() as conn:
        for i in range(80):
            _enqueue_in(
                conn, world, f"busy_a_{tag}_{i}", prompt="busy", group_key=f"busy_a_{tag}", group_limit=1
            )
    b1 = _enqueue(tx, world, f"other_b1_{tag}", group_key=f"other_b_{tag}", group_limit=2)
    b2 = _enqueue(tx, world, f"other_b2_{tag}", group_key=f"other_b_{tag}", group_limit=2)
    t0 = time.perf_counter()
    got = _claim_all(s, limit=4)
    elapsed = time.perf_counter() - t0
    assert {c["launch_id"] for c in got} == {b1, b2}
    assert elapsed < 1.0, f"Claiming around a busy group was too slow: {elapsed:.2f}s"

    _cancel_bg(tx)
    with tx() as conn:
        for i in range(10):
            _enqueue_in(
                conn, world, f"flood_c_{tag}_{i}", prompt="flood", group_key=f"flood_c_{tag}", group_limit=10
            )
    d1 = _enqueue(tx, world, f"fair_d1_{tag}", group_key=f"fair_d_{tag}", group_limit=1)
    fair_got = _claim_all(s, limit=4)
    assert d1 in {c["launch_id"] for c in fair_got}, f"Busy Group C starved Group D: {fair_got}"

    room2 = f.space(world["ada"], name=f"Room2_{tag}")
    _cancel_bg(tx)
    _enqueue(tx, world, f"locked_r1_{tag}", group_key=f"lr1_{tag}", group_limit=1)
    r2_lid = _enqueue(
        tx, world, f"unlocked_r2_{tag}", space_id=room2, prompt="room2", group_key=f"lr2_{tag}", group_limit=1
    )
    url = os.environ["CONCLAVE_APP_DB_URL"]
    with psycopg.connect(url, row_factory=dict_row) as holder:
        holder.execute("select 1 from space where space_id = %s for update", (world["room"],))
        t0 = time.perf_counter()
        assert [c["launch_id"] for c in _claim_all(s, limit=4)] == [r2_lid]
        assert time.perf_counter() - t0 < 1.0
        holder.rollback()

    with psycopg.connect(url, row_factory=dict_row) as fk_holder:
        fk_holder.execute("select 1 from space where space_id = %s for key share", (world["room"],))
        assert len(_claim_all(s, limit=4)) == 1
        fk_holder.rollback()


def test_raising_result_handler_does_not_block_claims_or_other_outcomes(apps, world, tx, caplog):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job
    from session_svc.tasks.launches import failures, outcomes

    s, f = apps["session"], world["f"]
    _cancel_bg(tx)
    run_job(db, "launch-outcomes")

    tag = uuid.uuid4().hex[:6]
    ok_seen, done_attempts, fallback_seen, flaky_calls, always_calls = [], [], [], [0], [0]

    def _boom_on_done(conn, o):
        if o.status == "done":
            done_attempts.append(o.purpose_ref)
            raise RuntimeError("boom on done")
        fallback_seen.append(o)

    def _flaky_handler(conn, o):
        flaky_calls[0] += 1
        if flaky_calls[0] == 1:
            raise RuntimeError("transient db hiccup")
        ok_seen.append(o)

    def _always_boom(conn, o):
        always_calls[0] += 1
        raise RuntimeError("permanent crash")

    handlers = {
        f"ok_{tag}": lambda conn, o: ok_seen.append(o),
        f"boom_done_{tag}": _boom_on_done,
        f"flaky_{tag}": _flaky_handler,
        f"always_{tag}": _always_boom,
    }
    for name, fn in handlers.items():
        outcomes.on_result(name)(fn)
    try:
        bad_lnc = _enqueue(tx, world, f"bad_claim_{tag}", requested_by=world["cy"], purpose=f"always_{tag}")
        good_lnc = _enqueue(tx, world, f"good_claim_{tag}", requested_by=world["ada"], purpose=f"ok_{tag}")
        with caplog.at_level(logging.ERROR, logger="conclave.launches"):
            claimed = _claim_all(s, limit=10)
        assert [c["launch_id"] for c in claimed] == [good_lnc]
        assert f.sql("select status from agent_launch where launch_id = %s", bad_lnc)[0]["status"] == "failed"
        assert any(bad_lnc in rec.getMessage() for rec in caplog.records)
        _finish_all(s, claimed)

        c_boom = _enqueue_and_claim(s, tx, world, f"done_fail_{tag}", purpose=f"boom_done_{tag}")
        ok(s.post(f"/v1/tasks/{c_boom['task_id']}/result", json={"result": {"value": 42}}), 200)
        assert len(done_attempts) == 1 and fallback_seen == []
        run_job(db, "launch-outcomes")
        assert len(done_attempts) == 1
        delays: list[float] = []
        for expected_attempt in range(2, outcomes.MAX_HANDLE_ATTEMPTS + 1):
            r = _failure_row(f, c_boom["task_id"])
            assert r["attempts"] == expected_attempt - 1 and r["status"] == "retry"
            delays.append(float(r["delay"]))
            _due_failure(f, c_boom["task_id"])
            run_job(db, "launch-outcomes")
            assert len(done_attempts) == expected_attempt
        assert sum(delays) >= 60.0, f"launch-outcomes gave up too fast: {delays}"
        assert delays == sorted(delays) and delays[0] >= 5.0
        run_job(db, "launch-outcomes")
        assert len(done_attempts) == outcomes.MAX_HANDLE_ATTEMPTS == 4
        assert (
            len(fallback_seen) == 1
            and fallback_seen[0].status == "failed"
            and fallback_seen[0].purpose_ref == f"done_fail_{tag}"
        )
        assert f.sql("select status from task where task_id = %s", c_boom["task_id"])[0]["status"] == "failed"
        frow = _failure_row(f, c_boom["task_id"])
        assert frow["status"] == "failed" and frow["attempts"] == outcomes.MAX_HANDLE_ATTEMPTS

        ok_seen.clear()
        c_flaky = _enqueue_and_claim(s, tx, world, f"flaky_ref_{tag}", purpose=f"flaky_{tag}")
        ok(s.post(f"/v1/tasks/{c_flaky['task_id']}/result", json={"result": {"value": 7}}), 200)
        assert ok_seen == []
        _due_failure(f, c_flaky["task_id"])
        run_job(db, "launch-outcomes")
        assert len(ok_seen) == 1 and ok_seen[0].result == {"value": 7}
        assert _failure_row(f, c_flaky["task_id"]) is None

        ok_seen.clear()
        always_calls[0] = 0
        _enqueue(tx, world, f"ab_1_{tag}", purpose=f"always_{tag}")
        _enqueue(tx, world, f"ok_2_{tag}", purpose=f"ok_{tag}")
        by_ref = {
            ok(s.get(f"/v1/tasks/{c['task_id']}"))["purpose_ref"]: c["task_id"]
            for c in _claim_all(s, limit=10)
        }
        _post_result(s, by_ref[f"ab_1_{tag}"], error="err1")
        _post_result(s, by_ref[f"ok_2_{tag}"], error="err2")
        run_job(db, "launch-outcomes")
        assert [o.purpose_ref for o in ok_seen] == [f"ok_2_{tag}"] and always_calls[0] == 1
        for _ in range(outcomes.MAX_HANDLE_ATTEMPTS + 1):
            _due_failure(f, by_ref[f"ab_1_{tag}"])
            run_job(db, "launch-outcomes")
        assert always_calls[0] == outcomes.MAX_HANDLE_ATTEMPTS

        caplog.clear()
        c_un = _enqueue_and_claim(s, tx, world, f"unstarted_{tag}", purpose=f"ok_{tag}")
        ok(s.post(f"/v1/launches/{c_un['launch_id']}/failed", json={"error": "temporal blip"}))
        with caplog.at_level(logging.ERROR, logger="conclave.launches"):
            run_job(db, "launch-outcomes")
        assert not any("unstarted" in rec.getMessage() for rec in caplog.records)

        c_lo = _enqueue_and_claim(s, tx, world, f"lock_ord_{tag}", purpose=f"ok_{tag}")
        url = os.environ["CONCLAVE_APP_DB_URL"]
        started_give_up, give_up_done, give_up_err = threading.Event(), threading.Event(), []
        with psycopg.connect(url, row_factory=dict_row) as hold_launch:
            hold_launch.execute(
                "select 1 from agent_launch where launch_id = %s for update", (c_lo["launch_id"],)
            )

            def _run_give_up():
                try:
                    with tx() as conn:
                        started_give_up.set()
                        failures._give_up_outcome(
                            conn,
                            {"kind": "task.finished", "ref_id": c_lo["task_id"], "payload": {}},
                            RuntimeError("boom"),
                        )
                except BaseException as exc:
                    give_up_err.append(exc)
                finally:
                    give_up_done.set()

            th = threading.Thread(target=_run_give_up)
            th.start()
            assert started_give_up.wait(timeout=5)
            time.sleep(0.15)
            assert not give_up_done.is_set(), "_give_up_outcome should be waiting on agent_launch"
            with psycopg.connect(url, row_factory=dict_row) as check_task:
                row_t = check_task.execute(
                    "select task_id from task where task_id = %s for update nowait", (c_lo["task_id"],)
                ).fetchone()
                assert row_t["task_id"] == c_lo["task_id"]
                check_task.rollback()
            hold_launch.rollback()
            th.join(timeout=5)
        assert not give_up_err, give_up_err
    finally:
        for name in handlers:
            outcomes._HANDLERS.pop(name, None)


def test_drain_consumers_isolate_bad_events_and_retry(apps, world, tx, monkeypatch, caplog):
    from session_svc.app import db
    from session_svc.automation.events import draining, emitting
    from session_svc.automation.events import settings as events_settings
    from session_svc.automation.jobs import run_job
    from session_svc.monitors import event_triggers as monitor_events
    from session_svc.notifications.event_notices import work
    from session_svc.verification.checks import starting

    f = world["f"]
    tag = uuid.uuid4().hex[:6]

    consumer = f"c_{tag}"
    with tx() as conn:
        draining.drain(conn, consumer)
    with tx() as conn:
        bad_id = emitting.emit(conn, "data.changed", ref_id=f"bad_{tag}")
        emitting.emit(conn, "data.changed", ref_id=f"good_{tag}")
    seen: list[str] = []
    bad_tries = [0]

    def _handle(conn, e):
        if e["ref_id"] == f"bad_{tag}":
            bad_tries[0] += 1
            raise RuntimeError("corrupt event")
        seen.append(e["ref_id"])

    with caplog.at_level(logging.ERROR, logger="conclave.events"):
        with tx() as conn:
            draining.consume(conn, consumer, _handle, kinds={"data.changed"})
        assert seen == [f"good_{tag}"] and bad_tries[0] == 1
        with tx() as conn:
            assert draining.consume(conn, consumer, _handle, kinds={"data.changed"}) == 0
        assert bad_tries[0] == 1
        observed_delays: list[float] = []
        for attempt in range(2, events_settings.MAX_EVENT_ATTEMPTS + 1):
            with tx() as conn:
                r = conn.execute(
                    """select status, attempts, extract(epoch from (next_try_at - updated_at)) as delay
                       from domain_event_failure where consumer = %s and event_id = %s""",
                    (consumer, bad_id),
                ).fetchone()
                assert r["status"] == "retry" and r["attempts"] == attempt - 1
                observed_delays.append(round(float(r["delay"])))
                conn.execute(
                    "update domain_event_failure set next_try_at = now() where consumer = %s and event_id = %s",
                    (consumer, bad_id),
                )
            with tx() as conn:
                draining.consume(conn, consumer, _handle, kinds={"data.changed"})
            assert bad_tries[0] == attempt
        with tx() as conn:
            assert draining.consume(conn, consumer, _handle, kinds={"data.changed"}) == 0
    assert events_settings.MAX_EVENT_ATTEMPTS == 4 and observed_delays == [10, 60, 300] and bad_tries[0] == 4
    assert any(str(bad_id) in rec.getMessage() for rec in caplog.records)
    assert f.sql(
        "select status, attempts from domain_event_failure where consumer = %s and event_id = %s",
        consumer,
        bad_id,
    )[0] == {"status": "failed", "attempts": 4}

    for _ in range(20):
        run_job(db, "monitor-events")
    m_seen: list[str] = []
    orig_data = monitor_events._data_event

    def _flaky_data(conn, e):
        if e["ref_id"] == f"mbad_{tag}":
            raise RuntimeError("monitor event boom")
        m_seen.append(e["ref_id"])
        return orig_data(conn, e)

    monkeypatch.setattr(monitor_events, "_data_event", _flaky_data)
    with tx() as conn:
        emitting.emit(conn, "data.changed", ref_id=f"mbad_{tag}", payload={"store": "store1"})
        emitting.emit(conn, "data.changed", ref_id=f"mgood_{tag}", payload={"store": "store1"})
    run_job(db, "monitor-events")
    assert f"mgood_{tag}" in m_seen

    for _ in range(20):
        run_job(db, "verify-new-answers")
    v_seen: list[str] = []

    def _flaky_wants(conn, task):
        if task["task_id"] == f"vbad_{tag}":
            raise RuntimeError("verify boom")
        v_seen.append(task["task_id"])
        return False

    monkeypatch.setattr(starting, "wants_check", _flaky_wants)
    m1 = f.message(world["room"], world["ada"], "m1")["message_id"]
    m2 = f.message(world["room"], world["ada"], "m2")["message_id"]
    monkeypatch.setattr(
        starting,
        "message_run",
        lambda conn, msg: {"task_id": f"vbad_{tag}" if msg["message_id"] == m1 else f"vgood_{tag}"},
    )
    with tx() as conn:
        emitting.emit(conn, "message.posted", ref_id=m1, space_id=world["room"], payload={"kind": "agent"})
        emitting.emit(conn, "message.posted", ref_id=m2, space_id=world["room"], payload={"kind": "agent"})
    run_job(db, "verify-new-answers")
    assert v_seen == [f"vgood_{tag}"]

    while run_job(db, "notification-events"):
        pass
    n_tries = [0]
    orig_on_msg = work._HANDLERS["message.posted"]

    def _flaky_notify(conn, e):
        if e["ref_id"] == m1:
            n_tries[0] += 1
            if n_tries[0] == 1:
                raise RuntimeError("transient notify error")
        return orig_on_msg(conn, e)

    monkeypatch.setitem(work._HANDLERS, "message.posted", _flaky_notify)
    with tx() as conn:
        ev_n = emitting.emit(
            conn, "message.posted", ref_id=m1, space_id=world["room"], payload={"kind": "user"}
        )
    run_job(db, "notification-events")
    assert n_tries[0] == 1 and run_job(db, "notification-events") == 0
    f.sql(
        "update domain_event_failure set next_try_at = now() where consumer = 'notifications' and event_id = %s",
        ev_n,
    )
    run_job(db, "notification-events")
    assert n_tries[0] == 2
