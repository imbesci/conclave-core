"""The shared base for the feature suite: the event stream, notifications, and background runs with structured results."""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager

import psycopg
import pytest
from conftest import CoreFactory, ok
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

SCHEMA = {
    "type": "object",
    "properties": {"value": {"type": "number"}, "unit": {"type": "string"}},
    "required": ["value"],
    "additionalProperties": False,
}


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    grp = f.group("g", "Suite")
    people = {n: f.principal(n, n.title(), groups=[grp] if n != "bo" else []) for n in ("ada", "bo", "cy")}
    ok(f.s.post("/v1/agent-definitions", json={"role": "extractor_t", "version": 1, "tools": ["room_files.read"], "description": "test"}))
    room = f.space(people["ada"], [people["bo"]], name="Suite")
    return {**people, "room": room, "tag": f.tag, "grp": grp, "f": f}


@pytest.fixture()
def tx(apps):
    from session_svc.app import db

    return db.tx


@pytest.fixture()
def handled():
    from session_svc import launches

    seen: list = []
    launches.on_result("test")(lambda conn, o: seen.append(o))
    yield seen
    launches._HANDLERS.pop("test", None)


def _enqueue_in(conn, world, ref, **kw):
    from session_svc.launches import enqueue_run

    return enqueue_run(
        conn,
        space_id=kw.pop("space_id", world["room"]),
        requested_by=kw.pop("requested_by", world["ada"]),
        role="extractor_t",
        prompt=kw.pop("prompt", "Read the file"),
        purpose=kw.pop("purpose", "test"),
        purpose_ref=ref,
        result_schema=SCHEMA,
        group_key=kw.pop("group_key", ref),
        **kw,
    )


def _enqueue(tx, world, ref, **kw):
    with tx() as conn:
        return _enqueue_in(conn, world, ref, **kw)


def _claim_all(s, limit=20):
    return ok(s.post("/v1/launches/claim", json={"limit": limit}))


def _post_result(s, task_id, **body):
    return ok(s.post(f"/v1/tasks/{task_id}/result", json=body))


def _finish_all(s, claimed):
    for c in claimed:
        _post_result(s, c["task_id"], result={"value": 1})


def _cancel_bg(tx):
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")


def _due_failure(f: CoreFactory, ref_id: str, consumer: str = "launch-outcomes") -> None:
    f.sql(
        "update domain_event_failure f set next_try_at = now() from domain_event e where f.event_id = e.event_id and f.consumer = %s and e.ref_id = %s",
        consumer, ref_id,
    )


def _failure_row(f: CoreFactory, ref_id: str, consumer: str = "launch-outcomes"):
    rows = f.sql(
        """select f.attempts, f.status, extract(epoch from (f.next_try_at - f.updated_at)) as delay
           from domain_event_failure f join domain_event e using (event_id)
           where f.consumer = %s and e.ref_id = %s""",
        consumer, ref_id,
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


def test_events_come_from_triggers_and_drain_once_in_commit_order(apps, world, tx):
    from session_svc.events import drain, emit

    f = world["f"]
    consumer = f"t_{uuid.uuid4().hex[:6]}"
    with tx() as conn:
        assert drain(conn, consumer) == []  # a new consumer starts at the present, not with old history
    mid = f.message(world["room"], world["ada"], "secret words")["message_id"]
    with tx() as conn:
        got = drain(conn, consumer, kinds={"message.posted"})
    assert [e["ref_id"] for e in got] == [mid]
    assert "secret words" not in str(got)  # ids and labels only
    with tx() as conn:
        assert drain(conn, consumer) == []

    # A slow writer that took its place in line first must not be skipped when a later one commits before it.
    url = os.environ["CONCLAVE_APP_DB_URL"]
    with psycopg.connect(url, row_factory=dict_row) as slow, psycopg.connect(url, row_factory=dict_row) as fast:
        emit(slow, "data.changed", ref_id="slow")
        emit(fast, "data.changed", ref_id="fast")
        fast.commit()
        with tx() as conn:
            assert drain(conn, consumer) == []
        slow.commit()
    with tx() as conn:
        assert {e["ref_id"] for e in drain(conn, consumer)} == {"slow", "fast"}

    # If handling fails, the cursor doesn't move.
    with tx() as conn:
        emit(conn, "data.changed", ref_id="retry")
    with pytest.raises(RuntimeError), tx() as conn:
        assert drain(conn, consumer)
        raise RuntimeError("handler failed")
    with tx() as conn:
        assert [e["ref_id"] for e in drain(conn, consumer)] == ["retry"]


def test_notify_respects_membership_labels_and_dedupe(apps, world, tx):
    from session_svc.notify import notify

    lbl = world["f"].label([world["grp"]])
    everyone = [world["ada"], world["bo"], world["cy"], "nobody"]
    with tx() as conn:
        told = notify(
            conn, everyone, kind="test", title="New figure", body="Headroom is 9%", space_id=world["room"],
            label_ids=[lbl], dedupe_key="k1",
        )
        again = notify(
            conn, everyone, kind="test", title="New figure", space_id=world["room"],
            label_ids=[lbl], dedupe_key="k1",
        )
        rows = conn.execute(
            "select principal_id, body from notification where dedupe_key = 'k1' and principal_id = any(%s)", (everyone,)
        ).fetchall()
    assert set(told) == {world["ada"]} and again == []  # bo lacks lbl and cy isn't in the room
    assert {r["principal_id"]: r["body"] for r in rows} == {world["ada"]: "Headroom is 9%"}


def test_background_run_returns_a_checked_result_to_its_feature(apps, world, tx, handled):
    s = apps["session"]
    _finish_all(s, _claim_all(s))
    handled.clear()
    _enqueue(tx, world, "r1")
    (c,) = _claim_all(s)
    ok(s.post(f"/v1/launches/{c['launch_id']}/started"))
    task = ok(s.get(f"/v1/tasks/{c['task_id']}"))
    assert (task["purpose"], task["purpose_ref"], task["result_schema"]) == ("test", "r1", SCHEMA)
    assert ok(s.get(f"/v1/spaces/{world['room']}/tasks", params={"viewer": world["ada"]})) == []

    assert _post_result(s, c["task_id"], result={"value": 9.5, "unit": "%"})["status"] == "done"
    (o,) = handled
    assert (o.status, o.purpose_ref, o.result) == ("done", "r1", {"value": 9.5, "unit": "%"})
    # Posting again changes nothing, and nothing was written into the chat.
    assert _post_result(s, c["task_id"], result={"value": 1})["ok"] is False
    assert len(handled) == 1
    msgs = ok(s.get(f"/v1/spaces/{world['room']}/messages", params={"viewer": world["ada"]}))
    assert not [m for m in msgs if m.get("task_id") == c["task_id"]]


def test_bad_failed_and_cancelled_runs_reach_the_feature(apps, world, tx, handled):
    from session_svc.app import db
    from session_svc.jobs import run_job
    from session_svc.launches import cancel_runs

    s = apps["session"]
    run_job(db, "launch-outcomes")
    handled.clear()
    for ref in ("bad", "failed", "stopped"):
        _enqueue(tx, world, ref)
    by_ref = {ok(s.get(f"/v1/tasks/{c['task_id']}"))["purpose_ref"]: c["task_id"] for c in _claim_all(s)}
    bad = _post_result(s, by_ref["bad"], result={"value": "nine"})
    assert bad["status"] == "failed" and "requested format" in bad["error"]
    _post_result(s, by_ref["failed"], error="no such page")
    with tx() as conn:
        assert cancel_runs(conn, purpose_ref="stopped") == [by_ref["stopped"]]
    run_job(db, "launch-outcomes")
    ends = {o.purpose_ref: (o.status, o.error) for o in handled}
    assert ends["bad"][0] == "failed" and "requested format" in ends["bad"][1]
    assert ends["failed"] == ("failed", "no such page")
    assert ends["stopped"] == ("cancelled", "the run was cancelled")


def test_groups_are_limited_and_people_outside_the_room_cannot_run(apps, world, tx, handled):
    s = apps["session"]
    for i in range(5):
        _enqueue(tx, world, f"g{i}", group_key="grid", group_limit=2)
    first = _claim_all(s)
    assert len(first) == 2 and _claim_all(s) == []
    _finish_all(s, first)
    assert len(_claim_all(s)) == 2

    handled.clear()
    _enqueue(tx, world, "outsider", requested_by=world["cy"])
    assert _claim_all(s) == []
    (o,) = handled
    assert o.status == "failed" and "not in this space" in o.error


def _fails_to_start(s, f, launch: str, **body) -> bool:
    f.sql("update agent_launch set not_before = now() where launch_id = %s", launch)
    assert launch in [c["launch_id"] for c in _claim_all(s)]
    return ok(s.post(f"/v1/launches/{launch}/failed", json=body))["retry"]


def test_a_run_waits_out_an_outage_and_is_given_up_after_a_day(apps, world, tx, handled):
    s, f = apps["session"], world["f"]
    launch = _enqueue(tx, world, "flaky")
    for _ in range(25):
        assert _fails_to_start(s, f, launch, error="temporal is down") is True
    (row,) = f.sql("select status, not_before - now() as wait from agent_launch where launch_id = %s", launch)
    assert row["status"] == "queued" and 290 < row["wait"].total_seconds() <= 300
    assert not [o for o in handled if o.purpose_ref == "flaky"]
    f.sql("update agent_launch set created_at = now() - interval '25 hours' where launch_id = %s", launch)
    assert _fails_to_start(s, f, launch, error="temporal is down") is False
    assert [o.error for o in handled if o.purpose_ref == "flaky"] == ["temporal is down"]


def test_a_run_that_is_refused_is_given_up_soon(apps, world, tx, handled):
    s, f = apps["session"], world["f"]
    launch = _enqueue(tx, world, "refused")
    assert [_fails_to_start(s, f, launch, error="too large", refused=True) for _ in range(3)] == [True, True, False]
    assert [o.error for o in handled if o.purpose_ref == "refused"] == ["too large"]


def test_a_generated_file_keeps_its_sources_labels_and_becomes_the_next_version(apps, tx, world):
    from conclave_labels import Label
    from conclave_policy import intern_label
    from fastapi import HTTPException
    from session_svc.stored_files import StoredFile, save_artifact

    file = StoredFile(
        uri="file:///tmp/grid.xlsx",
        name="Grid export.xlsx",
        kind="xlsx",
        size_bytes=10,
        meta={"raw_sha256": "abc"},
        chunks=[{"text": "Leverage 4.2x", "page": 1, "heading": "Sheet1"}, {"text": " "}],
    )
    with tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (world["room"],)).fetchone()
        label = int(intern_label(conn, Label.of([world["grp"]], [])))
        first = save_artifact(
            conn, file, space=space, saved_by=world["ada"], label_ids=[label], source={"feature": "grid", "ref": "grd_1"}
        )
        assert (first["version"], first["label_ids"], first["message_id"]) == (1, [label], None)
        with pytest.raises(HTTPException) as refused:
            save_artifact(conn, file, space=space, saved_by=world["bo"], label_ids=[label])
        assert refused.value.status_code == 403

        parent = conn.execute("select * from artifact where artifact_id = %s", (first["artifact_id"],)).fetchone()
        assert parent["meta"]["source"]["ref"] == "grd_1"
        second = save_artifact(
            conn, file, space=space, saved_by=world["ada"], revises=parent, note="Q4", message="Saved v{version}"
        )
        assert (second["version"], second["series_id"], second["label_ids"]) == (2, first["series_id"], [label])
        said = conn.execute("select body, label_ids from message where message_id = %s", (second["message_id"],)).fetchone()
        assert (said["body"]["text"], said["label_ids"]) == ("Saved v2", [label])
        chunks = conn.execute("select chunk_id from space_file_chunk where artifact_id = %s", (second["artifact_id"],)).fetchall()
        assert [c["chunk_id"] for c in chunks] == [f"{second['artifact_id']}#0"]


def test_cancelled_launch_never_restarts_after_failed_started_or_stale_reclaim(apps, world, tx):
    from session_svc.launches import cancel_runs

    s, f = apps["session"], world["f"]
    _cancel_bg(tx)

    # 1. Cancelled via cancel_runs while 'claimed': launch_failed, started, and stale reclaim must all ignore it.
    ref_a = f"stopped_{uuid.uuid4().hex[:6]}"
    lid_a = _enqueue(tx, world, ref_a)
    mine_a = next(c for c in _claim_all(s) if c["launch_id"] == lid_a)
    with tx() as conn:
        assert cancel_runs(conn, purpose_ref=ref_a) == [mine_a["task_id"]]
    assert ok(s.post(f"/v1/launches/{lid_a}/failed", json={"error": "temporal start timeout"})) == {"ok": False, "retry": False}
    assert ok(s.post(f"/v1/launches/{lid_a}/started")) == {"ok": False}
    f.sql(
        "update agent_launch set not_before = now() - interval '1 second', claimed_at = now() - interval '10 minutes' where launch_id = %s",
        lid_a,
    )
    assert [c for c in _claim_all(s) if c["launch_id"] == lid_a] == []

    # 2. Task cancelled directly (without cancel_runs) while launch is still 'claimed': launch_failed & started must refuse.
    def _direct_cancel(prefix: str) -> str:
        lid = _enqueue(tx, world, f"{prefix}_{uuid.uuid4().hex[:6]}")
        mine = next(c for c in _claim_all(s) if c["launch_id"] == lid)
        f.sql("update task set status = 'cancelled', ended_at = now() where task_id = %s", mine["task_id"])
        return lid

    lid_b = _direct_cancel("direct_cancel")
    assert ok(s.post(f"/v1/launches/{lid_b}/failed", json={"error": "workflow failed"})) == {"ok": False, "retry": False}
    assert f.sql("select status from agent_launch where launch_id = %s", lid_b)[0]["status"] == "cancelled"
    assert [c for c in _claim_all(s) if c["launch_id"] == lid_b] == []

    lid_c = _direct_cancel("direct_started")
    assert ok(s.post(f"/v1/launches/{lid_c}/started")) == {"ok": False}


def test_concurrent_claims_enforce_group_limit_and_global_ceiling(apps, world, tx, monkeypatch):
    from session_svc import app as session_app_mod

    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}

    # 1. Exact 2-replica barrier overlap on one group with group_limit=1.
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

    # 2. High-contention 6-replica race across 6 distinct groups must respect global ceiling=3.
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

    # 1. Group A is at its group_limit=1 with 80 older queued rows; Group B (newer) must be claimed immediately.
    tag = uuid.uuid4().hex[:6]
    a_first = _enqueue(tx, world, f"busy_a0_{tag}", group_key=f"busy_a_{tag}", group_limit=1)
    assert [c["launch_id"] for c in _claim_all(s, limit=1)] == [a_first]
    with tx() as conn:
        for i in range(80):
            _enqueue_in(conn, world, f"busy_a_{tag}_{i}", prompt="busy", group_key=f"busy_a_{tag}", group_limit=1)
    b1 = _enqueue(tx, world, f"other_b1_{tag}", group_key=f"other_b_{tag}", group_limit=2)
    b2 = _enqueue(tx, world, f"other_b2_{tag}", group_key=f"other_b_{tag}", group_limit=2)
    t0 = time.perf_counter()
    got = _claim_all(s, limit=4)
    elapsed = time.perf_counter() - t0
    assert {c["launch_id"] for c in got} == {b1, b2}
    assert elapsed < 1.0, f"Claiming around a busy group was too slow: {elapsed:.2f}s"

    # 2. Fair ordering: even when Group C has high group_limit and many older rows, Group D isn't starved.
    _cancel_bg(tx)
    with tx() as conn:
        for i in range(10):
            _enqueue_in(conn, world, f"flood_c_{tag}_{i}", prompt="flood", group_key=f"flood_c_{tag}", group_limit=10)
    d1 = _enqueue(tx, world, f"fair_d1_{tag}", group_key=f"fair_d_{tag}", group_limit=1)
    fair_got = _claim_all(s, limit=4)
    assert d1 in {c["launch_id"] for c in fair_got}, f"Busy Group C starved Group D: {fair_got}"

    # 3. A locked space row in Room 1 must not block claiming a launch in Room 2.
    room2 = f.space(world["ada"], name=f"Room2_{tag}")
    _cancel_bg(tx)
    _enqueue(tx, world, f"locked_r1_{tag}", group_key=f"lr1_{tag}", group_limit=1)
    r2_lid = _enqueue(tx, world, f"unlocked_r2_{tag}", space_id=room2, prompt="room2", group_key=f"lr2_{tag}", group_limit=1)
    url = os.environ["CONCLAVE_APP_DB_URL"]
    with psycopg.connect(url, row_factory=dict_row) as holder:
        holder.execute("select 1 from space where space_id = %s for update", (world["room"],))
        t0 = time.perf_counter()
        assert [c["launch_id"] for c in _claim_all(s, limit=4)] == [r2_lid]
        assert time.perf_counter() - t0 < 1.0
        holder.rollback()

    # 4. Concurrent child-table FK inserts (FOR KEY SHARE on space, e.g. notifications/messages) must NOT skip claims.
    with psycopg.connect(url, row_factory=dict_row) as fk_holder:
        fk_holder.execute("select 1 from space where space_id = %s for key share", (world["room"],))
        assert len(_claim_all(s, limit=4)) == 1
        fk_holder.rollback()


def test_raising_result_handler_does_not_block_claims_or_other_outcomes(apps, world, tx, caplog):
    from session_svc import launches
    from session_svc.app import db
    from session_svc.jobs import run_job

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
        launches.on_result(name)(fn)
    try:
        # 1. A raising handler during /launches/claim (_fail_launch) must not roll back other claims.
        bad_lnc = _enqueue(tx, world, f"bad_claim_{tag}", requested_by=world["cy"], purpose=f"always_{tag}")
        good_lnc = _enqueue(tx, world, f"good_claim_{tag}", requested_by=world["ada"], purpose=f"ok_{tag}")
        with caplog.at_level(logging.ERROR, logger="conclave.launches"):
            claimed = _claim_all(s, limit=10)
        assert [c["launch_id"] for c in claimed] == [good_lnc]
        assert f.sql("select status from agent_launch where launch_id = %s", bad_lnc)[0]["status"] == "failed"
        assert any(bad_lnc in rec.getMessage() for rec in caplog.records)
        _finish_all(s, claimed)

        # 2. A raising handler in submit_result commits the task, retries with spaced backoff (>60s total, 4 attempts),
        #    then marks failed and delivers a failed outcome so the feature does not stay "running" forever.
        c_boom = _enqueue_and_claim(s, tx, world, f"done_fail_{tag}", purpose=f"boom_done_{tag}")
        ok(s.post(f"/v1/tasks/{c_boom['task_id']}/result", json={"result": {"value": 42}}), 200)
        assert len(done_attempts) == 1 and fallback_seen == []
        # Immediate run_job must NOT burn retries before next_try_at.
        run_job(db, "launch-outcomes")
        assert len(done_attempts) == 1
        delays: list[float] = []
        for expected_attempt in range(2, launches.MAX_HANDLE_ATTEMPTS + 1):
            r = _failure_row(f, c_boom["task_id"])
            assert r["attempts"] == expected_attempt - 1 and r["status"] == "retry"
            delays.append(float(r["delay"]))
            _due_failure(f, c_boom["task_id"])
            run_job(db, "launch-outcomes")
            assert len(done_attempts) == expected_attempt
        assert sum(delays) >= 60.0, f"launch-outcomes gave up too fast: {delays}"
        assert delays == sorted(delays) and delays[0] >= 5.0
        # Extra run after giving up does not retry again.
        run_job(db, "launch-outcomes")
        assert len(done_attempts) == launches.MAX_HANDLE_ATTEMPTS == 4
        assert len(fallback_seen) == 1 and fallback_seen[0].status == "failed" and fallback_seen[0].purpose_ref == f"done_fail_{tag}"
        assert f.sql("select status from task where task_id = %s", c_boom["task_id"])[0]["status"] == "failed"
        frow = _failure_row(f, c_boom["task_id"])
        assert frow["status"] == "failed" and frow["attempts"] == launches.MAX_HANDLE_ATTEMPTS

        # 3. A transient failure in submit_result recovers on retry in launch-outcomes once due.
        ok_seen.clear()
        c_flaky = _enqueue_and_claim(s, tx, world, f"flaky_ref_{tag}", purpose=f"flaky_{tag}")
        ok(s.post(f"/v1/tasks/{c_flaky['task_id']}/result", json={"result": {"value": 7}}), 200)
        assert ok_seen == []
        _due_failure(f, c_flaky["task_id"])
        run_job(db, "launch-outcomes")
        assert len(ok_seen) == 1 and ok_seen[0].result == {"value": 7}
        assert _failure_row(f, c_flaky["task_id"]) is None

        # 4. In launch-outcomes, one always-raising failure handler must not block another outcome right after it.
        ok_seen.clear()
        always_calls[0] = 0
        _enqueue(tx, world, f"ab_1_{tag}", purpose=f"always_{tag}")
        _enqueue(tx, world, f"ok_2_{tag}", purpose=f"ok_{tag}")
        by_ref = {ok(s.get(f"/v1/tasks/{c['task_id']}"))["purpose_ref"]: c["task_id"] for c in _claim_all(s, limit=10)}
        _post_result(s, by_ref[f"ab_1_{tag}"], error="err1")
        _post_result(s, by_ref[f"ok_2_{tag}"], error="err2")
        run_job(db, "launch-outcomes")
        assert [o.purpose_ref for o in ok_seen] == [f"ok_2_{tag}"] and always_calls[0] == 1
        for _ in range(launches.MAX_HANDLE_ATTEMPTS + 1):
            _due_failure(f, by_ref[f"ab_1_{tag}"])
            run_job(db, "launch-outcomes")
        assert always_calls[0] == launches.MAX_HANDLE_ATTEMPTS

        # 5. launch_failed setting purpose='unstarted' must not log "no result handler for purpose unstarted".
        caplog.clear()
        c_un = _enqueue_and_claim(s, tx, world, f"unstarted_{tag}", purpose=f"ok_{tag}")
        ok(s.post(f"/v1/launches/{c_un['launch_id']}/failed", json={"error": "temporal blip"}))
        with caplog.at_level(logging.ERROR, logger="conclave.launches"):
            run_job(db, "launch-outcomes")
        assert not any("unstarted" in rec.getMessage() for rec in caplog.records)

        # 6. _give_up_outcome must lock agent_launch BEFORE task (agreed lock order: agent_launch -> task -> feature).
        c_lo = _enqueue_and_claim(s, tx, world, f"lock_ord_{tag}", purpose=f"ok_{tag}")
        url = os.environ["CONCLAVE_APP_DB_URL"]
        started_give_up, give_up_done, give_up_err = threading.Event(), threading.Event(), []
        with psycopg.connect(url, row_factory=dict_row) as hold_launch:
            hold_launch.execute("select 1 from agent_launch where launch_id = %s for update", (c_lo["launch_id"],))

            def _run_give_up():
                try:
                    with tx() as conn:
                        started_give_up.set()
                        launches._give_up_outcome(
                            conn, {"kind": "task.finished", "ref_id": c_lo["task_id"], "payload": {}}, RuntimeError("boom")
                        )
                except BaseException as exc:  # noqa: BLE001 - checked below
                    give_up_err.append(exc)
                finally:
                    give_up_done.set()

            th = threading.Thread(target=_run_give_up)
            th.start()
            assert started_give_up.wait(timeout=5)
            time.sleep(0.15)
            assert not give_up_done.is_set(), "_give_up_outcome should be waiting on agent_launch"
            # If _give_up_outcome had locked task first, NOWAIT on task would fail with LockNotAvailable!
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
            launches._HANDLERS.pop(name, None)


def test_drain_consumers_isolate_bad_events_and_retry(apps, world, tx, monkeypatch, caplog):
    from session_svc import events, monitor_events, notify_events, verification
    from session_svc.app import db
    from session_svc.jobs import run_job

    f = world["f"]
    tag = uuid.uuid4().hex[:6]

    # 1. events.consume directly: bad event does not block next event, retries 4 times with ~10s, 60s, 300s backoff, then fails.
    consumer = f"c_{tag}"
    with tx() as conn:
        events.drain(conn, consumer)
    with tx() as conn:
        bad_id = events.emit(conn, "data.changed", ref_id=f"bad_{tag}")
        events.emit(conn, "data.changed", ref_id=f"good_{tag}")
    seen: list[str] = []
    bad_tries = [0]

    def _handle(conn, e):
        if e["ref_id"] == f"bad_{tag}":
            bad_tries[0] += 1
            raise RuntimeError("corrupt event")
        seen.append(e["ref_id"])

    with caplog.at_level(logging.ERROR, logger="conclave.events"):
        with tx() as conn:
            events.consume(conn, consumer, _handle, kinds={"data.changed"})
        assert seen == [f"good_{tag}"] and bad_tries[0] == 1
        # Calling again immediately does NOT retry before backoff elapses.
        with tx() as conn:
            assert events.consume(conn, consumer, _handle, kinds={"data.changed"}) == 0
        assert bad_tries[0] == 1
        observed_delays: list[float] = []
        for attempt in range(2, events.MAX_EVENT_ATTEMPTS + 1):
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
                events.consume(conn, consumer, _handle, kinds={"data.changed"})
            assert bad_tries[0] == attempt
        # No further retries after MAX_EVENT_ATTEMPTS (4).
        with tx() as conn:
            assert events.consume(conn, consumer, _handle, kinds={"data.changed"}) == 0
    assert events.MAX_EVENT_ATTEMPTS == 4 and observed_delays == [10, 60, 300] and bad_tries[0] == 4
    assert any(str(bad_id) in rec.getMessage() for rec in caplog.records)
    assert f.sql("select status, attempts from domain_event_failure where consumer = %s and event_id = %s", consumer, bad_id)[0] == {"status": "failed", "attempts": 4}

    # 2. monitor-events consumer: one raising event does not block the next event.
    for _ in range(20):  # other tests' events first: a run takes 200 at a time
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
        events.emit(conn, "data.changed", ref_id=f"mbad_{tag}", payload={"store": "store1"})
        events.emit(conn, "data.changed", ref_id=f"mgood_{tag}", payload={"store": "store1"})
    run_job(db, "monitor-events")
    assert f"mgood_{tag}" in m_seen

    # 3. verification consumer: one raising event does not block the next agent answer.
    for _ in range(20):
        run_job(db, "verify-new-answers")
    v_seen: list[str] = []

    def _flaky_wants(conn, task):
        if task["task_id"] == f"vbad_{tag}":
            raise RuntimeError("verify boom")
        v_seen.append(task["task_id"])
        return False

    monkeypatch.setattr(verification, "wants_check", _flaky_wants)
    m1 = f.message(world["room"], world["ada"], "m1")["message_id"]
    m2 = f.message(world["room"], world["ada"], "m2")["message_id"]
    monkeypatch.setattr(
        verification, "message_run", lambda conn, msg: {"task_id": f"vbad_{tag}" if msg["message_id"] == m1 else f"vgood_{tag}"}
    )
    with tx() as conn:
        events.emit(conn, "message.posted", ref_id=m1, space_id=world["room"], payload={"kind": "agent"})
        events.emit(conn, "message.posted", ref_id=m2, space_id=world["room"], payload={"kind": "agent"})
    run_job(db, "verify-new-answers")
    assert v_seen == [f"vgood_{tag}"]

    # 4. notification-events consumer: transient failure waits for backoff then recovers on retry.
    while run_job(db, "notification-events"):
        pass
    n_tries = [0]
    orig_on_msg = notify_events._HANDLERS["message.posted"]

    def _flaky_notify(conn, e):
        if e["ref_id"] == m1:
            n_tries[0] += 1
            if n_tries[0] == 1:
                raise RuntimeError("transient notify error")
        return orig_on_msg(conn, e)

    monkeypatch.setitem(notify_events._HANDLERS, "message.posted", _flaky_notify)
    with tx() as conn:
        ev_n = events.emit(conn, "message.posted", ref_id=m1, space_id=world["room"], payload={"kind": "user"})
    run_job(db, "notification-events")
    assert n_tries[0] == 1 and run_job(db, "notification-events") == 0  # waiting for backoff
    f.sql("update domain_event_failure set next_try_at = now() where consumer = 'notifications' and event_id = %s", ev_n)
    run_job(db, "notification-events")
    assert n_tries[0] == 2
