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
            prompt="Read the file", purpose="test", purpose_ref=ref, result_schema=SCHEMA,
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
