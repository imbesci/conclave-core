from __future__ import annotations

import pytest

from tests.conftest import ok
from tests.tasks.background.helpers import SCHEMA, _claim_all, _enqueue, _finish_all, _post_result


@pytest.fixture()
def handled():
    from session_svc.tasks.launches import outcomes

    seen: list = []
    outcomes.on_result("test")(lambda conn, o: seen.append(o))
    yield seen
    outcomes._HANDLERS.pop("test", None)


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
    assert _post_result(s, c["task_id"], result={"value": 1})["ok"] is False
    assert len(handled) == 1
    msgs = ok(s.get(f"/v1/spaces/{world['room']}/messages", params={"viewer": world["ada"]}))
    assert not [m for m in msgs if m.get("task_id") == c["task_id"]]


def test_bad_failed_and_cancelled_runs_reach_the_feature(apps, world, tx, handled):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job
    from session_svc.tasks.launches.queueing import cancel_runs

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
    assert [_fails_to_start(s, f, launch, error="too large", refused=True) for _ in range(3)] == [
        True,
        True,
        False,
    ]
    assert [o.error for o in handled if o.purpose_ref == "refused"] == ["too large"]


def test_a_generated_file_keeps_its_sources_labels_and_becomes_the_next_version(apps, tx, world):
    from conclave_labels import Label
    from conclave_policy import intern_label
    from fastapi import HTTPException
    from session_svc.files.stored_files import StoredFile, save_artifact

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
            conn,
            file,
            space=space,
            saved_by=world["ada"],
            label_ids=[label],
            source={"feature": "grid", "ref": "grd_1"},
        )
        assert (first["version"], first["label_ids"], first["message_id"]) == (1, [label], None)
        with pytest.raises(HTTPException) as refused:
            save_artifact(conn, file, space=space, saved_by=world["bo"], label_ids=[label])
        assert refused.value.status_code == 403

        parent = conn.execute(
            "select * from artifact where artifact_id = %s", (first["artifact_id"],)
        ).fetchone()
        assert parent["meta"]["source"]["ref"] == "grd_1"
        second = save_artifact(
            conn,
            file,
            space=space,
            saved_by=world["ada"],
            revises=parent,
            note="Q4",
            message="Saved v{version}",
        )
        assert (second["version"], second["series_id"], second["label_ids"]) == (
            2,
            first["series_id"],
            [label],
        )
        said = conn.execute(
            "select body, label_ids from message where message_id = %s", (second["message_id"],)
        ).fetchone()
        assert (said["body"]["text"], said["label_ids"]) == ("Saved v2", [label])
        chunks = conn.execute(
            "select chunk_id from space_file_chunk where artifact_id = %s", (second["artifact_id"],)
        ).fetchall()
        assert [c["chunk_id"] for c in chunks] == [f"{second['artifact_id']}#0"]
