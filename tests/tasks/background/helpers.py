"""The shared base for the feature suite: the event stream, notifications, and background runs with structured results."""

from __future__ import annotations

from tests.conftest import ok

SCHEMA = {
    "type": "object",
    "properties": {"value": {"type": "number"}, "unit": {"type": "string"}},
    "required": ["value"],
    "additionalProperties": False,
}


def _enqueue_in(conn, world, ref, **kw):
    from session_svc.tasks.launches.queueing import enqueue_run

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
