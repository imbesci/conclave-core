from __future__ import annotations

import os
import uuid

import psycopg
import pytest
from psycopg.rows import dict_row


def test_events_come_from_triggers_and_drain_once_in_commit_order(apps, world, tx):
    from session_svc.automation.events.draining import drain
    from session_svc.automation.events.emitting import emit

    f = world["f"]
    consumer = f"t_{uuid.uuid4().hex[:6]}"
    with tx() as conn:
        assert drain(conn, consumer) == []
    mid = f.message(world["room"], world["ada"], "secret words")["message_id"]
    with tx() as conn:
        got = drain(conn, consumer, kinds={"message.posted"})
    assert [e["ref_id"] for e in got] == [mid]
    assert "secret words" not in str(got)
    with tx() as conn:
        assert drain(conn, consumer) == []

    url = os.environ["CONCLAVE_APP_DB_URL"]
    with (
        psycopg.connect(url, row_factory=dict_row) as slow,
        psycopg.connect(url, row_factory=dict_row) as fast,
    ):
        emit(slow, "data.changed", ref_id="slow")
        emit(fast, "data.changed", ref_id="fast")
        fast.commit()
        with tx() as conn:
            assert drain(conn, consumer) == []
        slow.commit()
    with tx() as conn:
        assert {e["ref_id"] for e in drain(conn, consumer)} == {"slow", "fast"}

    with tx() as conn:
        emit(conn, "data.changed", ref_id="retry")
    with pytest.raises(RuntimeError), tx() as conn:
        assert drain(conn, consumer)
        raise RuntimeError("handler failed")
    with tx() as conn:
        assert [e["ref_id"] for e in drain(conn, consumer)] == ["retry"]


def test_notify_respects_membership_labels_and_dedupe(apps, world, tx):
    from session_svc.notifications.notify import notify

    lbl = world["f"].label([world["grp"]])
    everyone = [world["ada"], world["bo"], world["cy"], "nobody"]
    with tx() as conn:
        told = notify(
            conn,
            everyone,
            kind="test",
            title="New figure",
            body="Headroom is 9%",
            space_id=world["room"],
            label_ids=[lbl],
            dedupe_key="k1",
        )
        again = notify(
            conn,
            everyone,
            kind="test",
            title="New figure",
            space_id=world["room"],
            label_ids=[lbl],
            dedupe_key="k1",
        )
        rows = conn.execute(
            "select principal_id, body from notification where dedupe_key = 'k1' and principal_id = any(%s)",
            (everyone,),
        ).fetchall()
    assert set(told) == {world["ada"]} and again == []
    assert {r["principal_id"]: r["body"] for r in rows} == {world["ada"]: "Headroom is 9%"}
