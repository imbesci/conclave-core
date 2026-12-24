"""The shared base for the feature suite: the event stream, notifications, and background runs with structured results."""

from __future__ import annotations

import os
import threading
import time
import uuid
from contextlib import contextmanager

import psycopg
import pytest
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
    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    people = {n: f"{n}_{tag}" for n in ("ada", "bo", "cy")}
    s.post("/v1/groups", json={"group_id": f"g_{tag}", "display_name": "Suite"}).raise_for_status()
    for n, pid in people.items():
        groups = [f"g_{tag}"] if n != "bo" else []
        s.post(
            "/v1/principals", json={"principal_id": pid, "display_name": n.title(), "groups": groups}
        ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": "extractor_t", "version": 1, "tools": ["room_files.read"], "description": "test"},
    ).raise_for_status()
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Suite", "created_by": people["ada"], "members": [people["ada"], people["bo"]]},
    ).json()["space_id"]
    return {**people, "room": room, "tag": tag}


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


def _enqueue(tx, world, ref, **kw):
    from session_svc.launches import enqueue_run

    with tx() as conn:
        return enqueue_run(
            conn, space_id=world["room"], requested_by=kw.pop("requested_by", world["ada"]), role="extractor_t",
            prompt="Read the file", purpose=kw.pop("purpose", "test"), purpose_ref=ref, result_schema=SCHEMA,
            group_key=kw.pop("group_key", ref), **kw,
        )


def _claim_all(s, limit=20):
    return s.post("/v1/launches/claim", json={"limit": limit}).json()


def _finish_all(s, claimed):
    for c in claimed:
        s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"value": 1}}).raise_for_status()


def test_events_come_from_triggers_and_drain_once_in_commit_order(apps, world, tx):
    from session_svc.events import drain, emit

    s = apps["session"]
    consumer = f"t_{uuid.uuid4().hex[:6]}"
    with tx() as conn:
        assert drain(conn, consumer) == []  # a new consumer starts at the present, not with old history
    mid = s.post(
        f"/v1/spaces/{world['room']}/messages", json={"author": world["ada"], "body": {"text": "secret words"}}
    ).json()["message_id"]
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

    lbl = apps["policy"].post("/v1/labels:intern", json={"all_of": [f"g_{world['tag']}"], "any_of": []}).json()["label_id"]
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
    s.post(f"/v1/launches/{c['launch_id']}/started").raise_for_status()
    task = s.get(f"/v1/tasks/{c['task_id']}").json()
    assert (task["purpose"], task["purpose_ref"], task["result_schema"]) == ("test", "r1", SCHEMA)
    assert s.get(f"/v1/spaces/{world['room']}/tasks", params={"viewer": world["ada"]}).json() == []

    out = s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"value": 9.5, "unit": "%"}}).json()
    assert out["status"] == "done"
    (o,) = handled
    assert (o.status, o.purpose_ref, o.result) == ("done", "r1", {"value": 9.5, "unit": "%"})
    # Posting again changes nothing, and nothing was written into the chat.
    assert s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"value": 1}}).json()["ok"] is False
    assert len(handled) == 1
    msgs = s.get(f"/v1/spaces/{world['room']}/messages", params={"viewer": world["ada"]}).json()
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
    by_ref = {s.get(f"/v1/tasks/{c['task_id']}").json()["purpose_ref"]: c["task_id"] for c in _claim_all(s)}
    bad = s.post(f"/v1/tasks/{by_ref['bad']}/result", json={"result": {"value": "nine"}}).json()
    assert bad["status"] == "failed" and "requested format" in bad["error"]
    s.post(f"/v1/tasks/{by_ref['failed']}/result", json={"error": "no such page"}).raise_for_status()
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


def test_a_run_that_could_not_start_is_retried_then_given_up(apps, world, tx, handled):
    s = apps["session"]
    launch = _enqueue(tx, world, "flaky")
    for attempt in range(3):
        with tx() as conn:
            conn.execute("update agent_launch set not_before = now() where launch_id = %s", (launch,))
        assert launch in [c["launch_id"] for c in _claim_all(s)]
        out = s.post(f"/v1/launches/{launch}/failed", json={"error": "temporal is down"}).json()
        assert out["retry"] is (attempt < 2)
    assert [o.error for o in handled if o.purpose_ref == "flaky"] == ["temporal is down"]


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
        label = int(intern_label(conn, Label.of([f"g_{world['tag']}"], [])))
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
        chunks = conn.execute(
            "select chunk_id from space_file_chunk where artifact_id = %s", (second["artifact_id"],)
        ).fetchall()
        assert [c["chunk_id"] for c in chunks] == [f"{second['artifact_id']}#0"]


def test_cancelled_launch_never_restarts_after_failed_started_or_stale_reclaim(apps, world, tx):
    from session_svc.launches import cancel_runs

    s = apps["session"]
    # Drain any leftover running background tasks from earlier tests.
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")

    # 1. Cancelled via cancel_runs while 'claimed': launch_failed, started, and stale reclaim must all ignore it.
    ref_a = f"stopped_{uuid.uuid4().hex[:6]}"
    lid_a = _enqueue(tx, world, ref_a)
    claimed = _claim_all(s)
    mine_a = next(c for c in claimed if c["launch_id"] == lid_a)
    with tx() as conn:
        assert cancel_runs(conn, purpose_ref=ref_a) == [mine_a["task_id"]]
    fail_resp = s.post(f"/v1/launches/{lid_a}/failed", json={"error": "temporal start timeout"}).json()
    assert fail_resp == {"ok": False, "retry": False}
    assert s.post(f"/v1/launches/{lid_a}/started").json() == {"ok": False}
    with tx() as conn:
        conn.execute(
            "update agent_launch set not_before = now() - interval '1 second', claimed_at = now() - interval '10 minutes' where launch_id = %s",
            (lid_a,),
        )
    assert [c for c in _claim_all(s) if c["launch_id"] == lid_a] == []

    # 2. Task cancelled directly (without cancel_runs) while launch is still 'claimed': launch_failed & started must refuse.
    ref_b = f"direct_cancel_{uuid.uuid4().hex[:6]}"
    lid_b = _enqueue(tx, world, ref_b)
    mine_b = next(c for c in _claim_all(s) if c["launch_id"] == lid_b)
    with tx() as conn:
        conn.execute("update task set status = 'cancelled', ended_at = now() where task_id = %s", (mine_b["task_id"],))
    assert s.post(f"/v1/launches/{lid_b}/failed", json={"error": "workflow failed"}).json() == {"ok": False, "retry": False}
    with tx() as conn:
        row_b = conn.execute("select status from agent_launch where launch_id = %s", (lid_b,)).fetchone()
    assert row_b["status"] == "cancelled"
    assert [c for c in _claim_all(s) if c["launch_id"] == lid_b] == []

    ref_c = f"direct_started_{uuid.uuid4().hex[:6]}"
    lid_c = _enqueue(tx, world, ref_c)
    mine_c = next(c for c in _claim_all(s) if c["launch_id"] == lid_c)
    with tx() as conn:
        conn.execute("update task set status = 'cancelled', ended_at = now() where task_id = %s", (mine_c["task_id"],))
    assert s.post(f"/v1/launches/{lid_c}/started").json() == {"ok": False}


def test_concurrent_claims_enforce_group_limit_and_global_ceiling(apps, world, tx, monkeypatch):
    from session_svc import app as session_app_mod

    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}

    # 1. Exact 2-replica barrier overlap on one group with group_limit=1.
    gkey = f"glim_{uuid.uuid4().hex[:6]}"
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")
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
                r = cli.post("/v1/launches/claim", json={"limit": 1})
                r.raise_for_status()
                got[idx] = r.json()

        threads = [threading.Thread(target=_replica, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
    finally:
        session_app_mod.db.tx = orig_tx

    gkey_claims = [c for batch in got for c in batch if c["launch_id"] in lids]
    assert len(gkey_claims) == 1, f"Expected 1 claim for group_limit=1, got {len(gkey_claims)}: {gkey_claims}"

    # 2. High-contention 6-replica race across 6 distinct groups must respect global ceiling=3.
    monkeypatch.setenv("CONCLAVE_BACKGROUND_MAX_RUNS", "3")
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")
    tag = uuid.uuid4().hex[:6]
    all_lids: set[str] = set()
    for g in range(6):
        for j in range(3):
            all_lids.add(_enqueue(tx, world, f"ceil_{tag}_{g}_{j}", group_key=f"cg_{tag}_{g}", group_limit=2))

    start_gate = threading.Barrier(6, timeout=5)
    batches: list[list[dict]] = [[] for _ in range(6)]

    def _racer(idx: int):
        with TestClient(session_app_mod.app, headers=headers) as cli:
            start_gate.wait()
            r = cli.post("/v1/launches/claim", json={"limit": 4})
            r.raise_for_status()
            batches[idx] = r.json()

    racers = [threading.Thread(target=_racer, args=(i,)) for i in range(6)]
    for t in racers:
        t.start()
    for t in racers:
        t.join(timeout=15)

    claimed = [c for b in batches for c in b if c["launch_id"] in all_lids]
    assert len(claimed) == 3, f"Expected exactly ceiling=3 claims across 6 replicas, got {len(claimed)}"
    assert len({c["launch_id"] for c in claimed}) == 3


def test_busy_or_locked_group_does_not_block_other_groups(apps, world, tx):
    s = apps["session"]
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")

    # 1. Group A is at its group_limit=1 with 80 older queued rows; Group B (newer) must be claimed immediately.
    tag = uuid.uuid4().hex[:6]
    a_first = _enqueue(tx, world, f"busy_a0_{tag}", group_key=f"busy_a_{tag}", group_limit=1)
    assert [c["launch_id"] for c in _claim_all(s, limit=1)] == [a_first]
    with tx() as conn:
        from session_svc.launches import enqueue_run

        for i in range(80):
            enqueue_run(
                conn, space_id=world["room"], requested_by=world["ada"], role="extractor_t",
                prompt="busy", purpose="test", purpose_ref=f"busy_a_{tag}_{i}", result_schema=SCHEMA,
                group_key=f"busy_a_{tag}", group_limit=1,
            )
    b1 = _enqueue(tx, world, f"other_b1_{tag}", group_key=f"other_b_{tag}", group_limit=2)
    b2 = _enqueue(tx, world, f"other_b2_{tag}", group_key=f"other_b_{tag}", group_limit=2)
    t0 = time.perf_counter()
    got = _claim_all(s, limit=4)
    elapsed = time.perf_counter() - t0
    assert {c["launch_id"] for c in got} == {b1, b2}
    assert elapsed < 1.0, f"Claiming around a busy group was too slow: {elapsed:.2f}s"

    # 2. Fair ordering: even when Group C has high group_limit and many older rows, Group D isn't starved.
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")
        from session_svc.launches import enqueue_run

        for i in range(10):
            enqueue_run(
                conn, space_id=world["room"], requested_by=world["ada"], role="extractor_t",
                prompt="flood", purpose="test", purpose_ref=f"flood_c_{tag}_{i}", result_schema=SCHEMA,
                group_key=f"flood_c_{tag}", group_limit=10,
            )
    d1 = _enqueue(tx, world, f"fair_d1_{tag}", group_key=f"fair_d_{tag}", group_limit=1)
    fair_got = _claim_all(s, limit=4)
    assert d1 in {c["launch_id"] for c in fair_got}, f"Busy Group C starved Group D: {fair_got}"

    # 3. A locked space row in Room 1 must not block claiming a launch in Room 2.
    room2 = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Room2_{tag}", "created_by": world["ada"], "members": [world["ada"]]},
    ).json()["space_id"]
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")
    _enqueue(tx, world, f"locked_r1_{tag}", group_key=f"lr1_{tag}", group_limit=1)
    with tx() as conn:
        from session_svc.launches import enqueue_run

        r2_lid = enqueue_run(
            conn, space_id=room2, requested_by=world["ada"], role="extractor_t",
            prompt="room2", purpose="test", purpose_ref=f"unlocked_r2_{tag}", result_schema=SCHEMA,
            group_key=f"lr2_{tag}", group_limit=1,
        )
    url = os.environ["CONCLAVE_APP_DB_URL"]
    with psycopg.connect(url, row_factory=dict_row) as holder:
        holder.execute("select 1 from space where space_id = %s for update", (world["room"],))
        t0 = time.perf_counter()
        got_r2 = _claim_all(s, limit=4)
        assert [c["launch_id"] for c in got_r2] == [r2_lid]
        assert time.perf_counter() - t0 < 1.0
        holder.rollback()

    # 4. Concurrent child-table FK inserts (FOR KEY SHARE on space, e.g. notifications/messages) must NOT skip claims.
    with psycopg.connect(url, row_factory=dict_row) as fk_holder:
        fk_holder.execute("select 1 from space where space_id = %s for key share", (world["room"],))
        got_r1 = _claim_all(s, limit=4)
        assert len(got_r1) == 1
        fk_holder.rollback()


def test_raising_result_handler_does_not_block_claims_or_other_outcomes(apps, world, tx, caplog):
    import logging

    from session_svc import launches
    from session_svc.app import db
    from session_svc.jobs import run_job

    s = apps["session"]
    with tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status in ('queued', 'claimed', 'started')")
        conn.execute("update task set status = 'cancelled', ended_at = now() where purpose <> 'chat' and status = 'running'")
    run_job(db, "launch-outcomes")

    tag = uuid.uuid4().hex[:6]
    ok_seen: list = []
    done_attempts: list[str] = []
    fallback_seen: list = []
    flaky_calls = [0]
    always_calls = [0]

    def _ok_handler(conn, o):
        ok_seen.append(o)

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

    launches.on_result(f"ok_{tag}")(_ok_handler)
    launches.on_result(f"boom_done_{tag}")(_boom_on_done)
    launches.on_result(f"flaky_{tag}")(_flaky_handler)
    launches.on_result(f"always_{tag}")(_always_boom)
    try:
        # 1. A raising handler during /launches/claim (_fail_launch) must not roll back other claims.
        bad_lnc = _enqueue(tx, world, f"bad_claim_{tag}", requested_by=world["cy"], purpose=f"always_{tag}")
        good_lnc = _enqueue(tx, world, f"good_claim_{tag}", requested_by=world["ada"], purpose=f"ok_{tag}")
        with caplog.at_level(logging.ERROR, logger="conclave.launches"):
            claimed = _claim_all(s, limit=10)
        assert [c["launch_id"] for c in claimed] == [good_lnc]
        with tx() as conn:
            bad_row = conn.execute("select status from agent_launch where launch_id = %s", (bad_lnc,)).fetchone()
        assert bad_row["status"] == "failed"
        assert any(bad_lnc in rec.getMessage() for rec in caplog.records)
        _finish_all(s, claimed)

        # 2. A raising handler in submit_result commits the task, retries with spaced backoff (>60s total, 4 attempts),
        #    then marks failed and delivers a failed outcome so the feature does not stay "running" forever.
        lid_boom = _enqueue(tx, world, f"done_fail_{tag}", purpose=f"boom_done_{tag}")
        (c_boom,) = _claim_all(s, limit=10)
        assert c_boom["launch_id"] == lid_boom
        resp = s.post(f"/v1/tasks/{c_boom['task_id']}/result", json={"result": {"value": 42}})
        assert resp.status_code == 200
        assert len(done_attempts) == 1
        assert fallback_seen == []
        # Immediate run_job must NOT burn retries before next_try_at.
        run_job(db, "launch-outcomes")
        assert len(done_attempts) == 1
        delays: list[float] = []
        for expected_attempt in range(2, launches.MAX_HANDLE_ATTEMPTS + 1):
            with tx() as conn:
                r = conn.execute(
                    """select f.attempts, f.status, extract(epoch from (f.next_try_at - f.updated_at)) as delay
                       from domain_event_failure f join domain_event e using (event_id)
                       where f.consumer = 'launch-outcomes' and e.ref_id = %s""",
                    (c_boom["task_id"],),
                ).fetchone()
                assert r["attempts"] == expected_attempt - 1 and r["status"] == "retry"
                delays.append(float(r["delay"]))
                conn.execute(
                    """update domain_event_failure f set next_try_at = now()
                       from domain_event e where f.event_id = e.event_id
                         and f.consumer = 'launch-outcomes' and e.ref_id = %s""",
                    (c_boom["task_id"],),
                )
            run_job(db, "launch-outcomes")
            assert len(done_attempts) == expected_attempt
        assert sum(delays) >= 60.0, f"launch-outcomes gave up too fast: {delays}"
        assert delays == sorted(delays) and delays[0] >= 5.0
        # Extra run after giving up does not retry again.
        run_job(db, "launch-outcomes")
        assert len(done_attempts) == launches.MAX_HANDLE_ATTEMPTS == 4
        assert len(fallback_seen) == 1
        assert fallback_seen[0].status == "failed"
        assert fallback_seen[0].purpose_ref == f"done_fail_{tag}"
        with tx() as conn:
            trow = conn.execute("select status from task where task_id = %s", (c_boom["task_id"],)).fetchone()
            frow = conn.execute(
                """select f.status, f.attempts from domain_event_failure f
                   join domain_event e using (event_id)
                   where f.consumer = 'launch-outcomes' and e.ref_id = %s""",
                (c_boom["task_id"],),
            ).fetchone()
        assert trow["status"] == "failed"
        assert frow["status"] == "failed" and frow["attempts"] == launches.MAX_HANDLE_ATTEMPTS

        # 3. A transient failure in submit_result recovers on retry in launch-outcomes once due.
        ok_seen.clear()
        lid_flaky = _enqueue(tx, world, f"flaky_ref_{tag}", purpose=f"flaky_{tag}")
        (c_flaky,) = _claim_all(s, limit=10)
        assert c_flaky["launch_id"] == lid_flaky
        resp = s.post(f"/v1/tasks/{c_flaky['task_id']}/result", json={"result": {"value": 7}})
        assert resp.status_code == 200
        assert ok_seen == []
        with tx() as conn:
            conn.execute(
                """update domain_event_failure f set next_try_at = now()
                   from domain_event e where f.event_id = e.event_id
                     and f.consumer = 'launch-outcomes' and e.ref_id = %s""",
                (c_flaky["task_id"],),
            )
        run_job(db, "launch-outcomes")
        assert len(ok_seen) == 1 and ok_seen[0].result == {"value": 7}
        with tx() as conn:
            rem = conn.execute(
                """select 1 from domain_event_failure f join domain_event e using (event_id)
                   where f.consumer = 'launch-outcomes' and e.ref_id = %s""",
                (c_flaky["task_id"],),
            ).fetchone()
        assert rem is None

        # 4. In launch-outcomes, one always-raising failure handler must not block another outcome right after it.
        ok_seen.clear()
        always_calls[0] = 0
        _enqueue(tx, world, f"ab_1_{tag}", purpose=f"always_{tag}")
        _enqueue(tx, world, f"ok_2_{tag}", purpose=f"ok_{tag}")
        pair = _claim_all(s, limit=10)
        by_ref = {s.get(f"/v1/tasks/{c['task_id']}").json()["purpose_ref"]: c["task_id"] for c in pair}
        s.post(f"/v1/tasks/{by_ref[f'ab_1_{tag}']}/result", json={"error": "err1"}).raise_for_status()
        s.post(f"/v1/tasks/{by_ref[f'ok_2_{tag}']}/result", json={"error": "err2"}).raise_for_status()
        run_job(db, "launch-outcomes")
        assert [o.purpose_ref for o in ok_seen] == [f"ok_2_{tag}"]
        assert always_calls[0] == 1
        for _ in range(launches.MAX_HANDLE_ATTEMPTS + 1):
            with tx() as conn:
                conn.execute(
                    """update domain_event_failure f set next_try_at = now()
                       from domain_event e where f.event_id = e.event_id
                         and f.consumer = 'launch-outcomes' and e.ref_id = %s""",
                    (by_ref[f"ab_1_{tag}"],),
                )
            run_job(db, "launch-outcomes")
        assert always_calls[0] == launches.MAX_HANDLE_ATTEMPTS

        # 5. launch_failed setting purpose='unstarted' must not log "no result handler for purpose unstarted".
        caplog.clear()
        lid_un = _enqueue(tx, world, f"unstarted_{tag}", purpose=f"ok_{tag}")
        (c_un,) = _claim_all(s, limit=10)
        assert c_un["launch_id"] == lid_un
        s.post(f"/v1/launches/{lid_un}/failed", json={"error": "temporal blip"}).raise_for_status()
        with caplog.at_level(logging.ERROR, logger="conclave.launches"):
            run_job(db, "launch-outcomes")
        assert not any("unstarted" in rec.getMessage() for rec in caplog.records)

        # 6. _give_up_outcome must lock agent_launch BEFORE task (agreed lock order: agent_launch -> task -> feature).
        lid_lo = _enqueue(tx, world, f"lock_ord_{tag}", purpose=f"ok_{tag}")
        (c_lo,) = _claim_all(s, limit=10)
        assert c_lo["launch_id"] == lid_lo
        url = os.environ["CONCLAVE_APP_DB_URL"]
        started_give_up = threading.Event()
        give_up_done = threading.Event()
        give_up_err: list[BaseException] = []
        with psycopg.connect(url, row_factory=dict_row) as hold_launch:
            hold_launch.execute("select 1 from agent_launch where launch_id = %s for update", (lid_lo,))

            def _run_give_up():
                try:
                    with tx() as conn:
                        started_give_up.set()
                        launches._give_up_outcome(
                            conn,
                            {"kind": "task.finished", "ref_id": c_lo["task_id"], "payload": {}},
                            RuntimeError("boom"),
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
        for name in (f"ok_{tag}", f"boom_done_{tag}", f"flaky_{tag}", f"always_{tag}"):
            launches._HANDLERS.pop(name, None)


def test_drain_consumers_isolate_bad_events_and_retry(apps, world, tx, monkeypatch, caplog):
    import logging

    from session_svc import events, monitor_events, notify_events, verification
    from session_svc.app import db
    from session_svc.jobs import run_job

    s = apps["session"]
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
        assert seen == [f"good_{tag}"]
        assert bad_tries[0] == 1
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
    assert events.MAX_EVENT_ATTEMPTS == 4
    assert observed_delays == [10, 60, 300]
    assert bad_tries[0] == 4
    assert any(str(bad_id) in rec.getMessage() for rec in caplog.records)
    with tx() as conn:
        row = conn.execute(
            "select status, attempts from domain_event_failure where consumer = %s and event_id = %s",
            (consumer, bad_id),
        ).fetchone()
    assert row == {"status": "failed", "attempts": 4}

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
    m1 = s.post(
        f"/v1/spaces/{world['room']}/messages", json={"author": world["ada"], "body": {"text": "m1"}}
    ).json()["message_id"]
    m2 = s.post(
        f"/v1/spaces/{world['room']}/messages", json={"author": world["ada"], "body": {"text": "m2"}}
    ).json()["message_id"]
    monkeypatch.setattr(
        verification,
        "message_run",
        lambda conn, msg: {"task_id": f"vbad_{tag}" if msg["message_id"] == m1 else f"vgood_{tag}"},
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
    assert n_tries[0] == 1
    assert run_job(db, "notification-events") == 0  # waiting for backoff
    with tx() as conn:
        conn.execute(
            "update domain_event_failure set next_try_at = now() where consumer = 'notifications' and event_id = %s",
            (ev_n,),
        )
    run_job(db, "notification-events")
    assert n_tries[0] == 2
