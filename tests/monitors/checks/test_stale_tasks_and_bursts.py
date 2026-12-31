from __future__ import annotations

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    HEADROOM,
    _add_member,
    _check,
    _claim,
    _create,
    _due,
    _job,
    _lead,
    _room,
)


def test_monitor_agent_tools_log_reads_even_with_empty_labels(w):
    room = _room(w)
    mid = _create(w, room)["monitor_id"]

    t_list = _lead(w, room)
    ok(w["s"].get(f"/v1/tasks/{t_list}/monitors"))
    assert (
        w["f"].sql(
            "select count(*)::int as n from read_log where root_task_id = %s and server = 'monitors'", t_list
        )[0]["n"]
        >= 1
    )

    t_pause = _lead(w, room)
    ok(w["s"].post(f"/v1/tasks/{t_pause}/monitors/{mid}/pause"))
    assert (
        w["f"].sql(
            "select count(*)::int as n from read_log where root_task_id = %s and server = 'monitors'", t_pause
        )[0]["n"]
        >= 1
    )


def test_stale_or_revoked_agent_task_rejected_on_monitor_endpoints_and_future_epoch_bounded(w, tx):
    from session_svc.monitors.store import Viewer, detail

    room = _room(w)
    m_e1 = _create(w, room)
    tid = _lead(w, room)

    _add_member(w, room, w["dee"])
    m_e2 = _create(w, room, name="Epoch 2 Watch")

    assert w["s"].get(f"/v1/tasks/{tid}/monitors").status_code == 409
    assert w["s"].post(f"/v1/tasks/{tid}/monitors", json=HEADROOM).status_code == 409
    assert w["s"].post(f"/v1/tasks/{tid}/monitors/{m_e1['monitor_id']}/pause").status_code == 409

    with tx() as conn:
        mon2 = conn.execute("select * from monitor where monitor_id = %s", (m_e2["monitor_id"],)).fetchone()
        scope1 = Viewer(w["ada"], 1, frozenset([w["label"]]), max_epoch=1)
        assert scope1.may_read(mon2) is False
        mon1 = conn.execute("select * from monitor where monitor_id = %s", (m_e1["monitor_id"],)).fetchone()
        conn.execute(
            "insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, trigger, status) values ('mck_fut', %s, %s, 2, '{}', 'manual', 'ok')",
            (mon1["monitor_id"], room),
        )
        conn.execute(
            "insert into monitor_alert (alert_id, monitor_id, check_id, space_id, epoch, label_ids, subject_id, figure_id, condition_id, summary, dedupe_key) "
            "values ('mal_fut', %s, 'mck_fut', %s, 2, '{}', %s, %s, %s, 'Future alert', 'fut_k')",
            (
                mon1["monitor_id"],
                room,
                mon1["subjects"][0]["id"],
                mon1["figures"][0]["id"],
                mon1["conditions"][0]["id"],
            ),
        )
        det1 = detail(conn, mon1, scope1)
        assert det1["alerts"] == [] and det1["last_alert"] is None

    tid2 = _lead(w, room)
    w["f"].sql("update epoch set end_reason = 'revocation' where space_id = %s and epoch = 2", room)
    assert w["s"].get(f"/v1/tasks/{tid2}/monitors").status_code == 409


def test_new_events_wake_monitor_during_retry_backoff_while_respecting_burst_and_daily_limit(w, tx):
    """W-11: A monitor in retry backoff still wakes for due event_due_at (news ends the wait),
    while scheduled ticks remain held back, event bursts stay coalesced, and daily_limit caps repeated failures."""
    from session_svc.automation.events import emitting
    from session_svc.monitors.checks import scheduling

    room = _room(w)
    m = _create(w, room, on_changes=["files", "documents", "data"])
    mid = m["monitor_id"]
    _check(w, m, 12.0)

    with tx() as conn:
        conn.execute(
            "update monitor set state = 'attention', fail_count = 3, retry_at = now() + interval '24 hours', "
            "next_check_at = now() - interval '5 minutes', event_due_at = null, daily_limit = 2 where monitor_id = %s",
            (mid,),
        )
        assert scheduling._tick(conn) == 0

    _job("monitor-events")
    with tx() as conn:
        for i in range(3):
            emitting.emit(conn, "document.added", ref_id=f"doc_burst_{i}", label_ids=[w["label"]])
    _job("monitor-events")
    first_due = _due(w, mid)
    assert first_due is not None
    with tx() as conn:
        assert scheduling._tick(conn) == 0
        emitting.emit(conn, "document.added", ref_id="doc_burst_extra", label_ids=[w["label"]])
    _job("monitor-events")
    assert _due(w, mid) == first_due

    with tx() as conn:
        conn.execute(
            "update monitor set event_due_at = now() - interval '1 minute', retry_at = now() + interval '24 hours' where monitor_id = %s",
            (mid,),
        )
        assert scheduling._tick(conn) >= 1
        row = conn.execute(
            "select retry_at, event_due_at from monitor where monitor_id = %s", (mid,)
        ).fetchone()
        chk = conn.execute(
            "select check_id, trigger, status from monitor_check where monitor_id = %s order by created_at desc limit 1",
            (mid,),
        ).fetchone()
    assert (
        chk["trigger"] == "event"
        and chk["status"] == "running"
        and row["retry_at"] is None
        and row["event_due_at"] is None
    )

    (c,) = _claim(w)
    ok(w["s"].post(f"/v1/tasks/{c['task_id']}/result", json={"error": "source timeout"}))
    _job("launch-outcomes")
    with tx() as conn:
        conn.execute(
            "insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, trigger, status) values ('mck_cap_1', %s, %s, 1, '{}', 'event', 'failed')",
            (mid, room),
        )
        conn.execute(
            "update monitor set retry_at = now() + interval '24 hours', event_due_at = now() - interval '1 minute' where monitor_id = %s",
            (mid,),
        )
        assert scheduling._tick(conn) == 0
        after = conn.execute(
            "select event_due_at, now() as ts from monitor where monitor_id = %s", (mid,)
        ).fetchone()
    assert after["event_due_at"] is not None and after["event_due_at"] > after["ts"]


def test_sentence_split_preserves_entity_abbreviations_in_peer_check():
    """F16: Single-letter-dot entity abbreviations like S.A., L.P., and U.S. do not split an entity from its figure."""
    from session_svc.monitors.readings.confirming import _CLAUSE_RE

    for text in (
        "Acme S.A. leverage was 3.2x.",
        "Apex L.P. headroom fell to 8.5%.",
        "U.S. Steel net leverage was 2.9x.",
    ):
        assert len(_CLAUSE_RE.split(text)) == 1, f"unexpected split on {text!r}"
