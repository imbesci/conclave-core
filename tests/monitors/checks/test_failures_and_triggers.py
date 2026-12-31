from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    NEWS,
    _act,
    _check,
    _claim,
    _create,
    _due,
    _finish,
    _get,
    _job,
    _reading,
    _room,
    _told,
    _upload,
)


def test_failures_back_off_then_ask_for_attention_once(w):
    m = _create(w, _room(w), name="Flaky")
    mid, sql = m["monitor_id"], w["f"].sql
    told = len(_told(w, w["ada"], "monitor.attention"))
    waits = []
    for i in range(4):
        if i:
            sql("update monitor set retry_at = now(), next_check_at = now() where monitor_id = %s", mid)
            _job("monitor-tick")
        (c,) = _claim(w)
        ok(w["s"].post(f"/v1/tasks/{c['task_id']}/result", json={"error": "model unavailable"}))
        _job("launch-outcomes")
        row = sql("select state, retry_at - now() as wait from monitor where monitor_id = %s", mid)[0]
        waits.append((row["state"], round(row["wait"].total_seconds() / 900)))
        sql("update monitor set next_check_at = now() where monitor_id = %s", mid)
        _job("monitor-tick")
        assert _claim(w) == []
    assert waits == [("watching", 1), ("watching", 4), ("attention", 16), ("attention", 96)]
    assert len(_told(w, w["ada"], "monitor.attention")) == told + 1
    d = _get(w, mid)
    assert d["last_check"]["problem"] == "The check couldn't finish." and "model unavailable" not in str(d)
    _check(w, m, 12, claim=False)
    assert _get(w, mid)["state"] == "watching"


def test_a_figure_that_was_never_found_asks_for_help_at_once(w):
    m = _create(w, _room(w), name="Nowhere")
    (c,) = _claim(w)
    _finish(w, c["task_id"], [_reading(m, status="not_available", why="Searched the warehouse and library.")])
    d = _get(w, m["monitor_id"])
    assert (
        d["state"] == "attention"
        and "Couldn't find Covenant headroom for Northwind Logistics" in d["state_reason"]
    )
    assert d["latest"][0]["status"] == "unavailable" and d["latest"][0]["shown"] == ""
    assert "Couldn't find" in _told(w, w["ada"], "monitor.attention")[-1]["body"]


def test_a_run_cut_short_by_an_access_change_is_repeated_not_counted(w):
    m = _create(w, _room(w, w["bo"]))
    (c,) = _claim(w)
    w["f"].sql("update task set status = 'cancelled' where task_id = %s", c["task_id"])
    _job("launch-outcomes")
    row = w["f"].sql("select * from monitor where monitor_id = %s", m["monitor_id"])[0]
    assert row["fail_count"] == 0 and row["retry_at"] is not None and row["state"] == "watching"


def test_only_events_that_can_matter_start_a_check_and_bursts_make_one(w):
    room, other = _room(w), _room(w)
    m = _create(w, room)
    _check(w, m, 12.4)
    mid = m["monitor_id"]

    def events(*evs):
        ok(w["s"].post("/v1/events", json={"events": list(evs)}))
        _job("monitor-events")

    _upload(w, other, "northwind.pdf", "Northwind covenant headroom 9%")
    _upload(w, room, "harbor.pdf", "Harbor Utilities outlook")
    events(
        {
            "kind": "data.changed",
            "ref_id": "exp-harbor",
            "payload": {"store": "store1", "kind": "exposure", "op": "changed"},
        },
        {
            "kind": "data.changed",
            "ref_id": "exp-northwind",
            "label_ids": [999_999],
            "payload": {"store": "store1"},
        },
        {"kind": "document.changed", "ref_id": "doc-other"},
    )
    assert _due(w, mid) is None

    record = {
        "kind": "data.changed",
        "ref_id": "exp-northwind",
        "label_ids": [w["label"]],
        "payload": {"store": "store1", "op": "changed"},
    }
    events(record)
    first = _due(w, mid)
    assert timedelta(minutes=2) < first - datetime.now(UTC) < timedelta(minutes=4)
    _upload(w, room, "certificate.pdf", "Northwind covenant headroom 9%")
    events(record, record)
    assert _due(w, mid) == first
    _job("monitor-tick")
    assert _claim(w) == []
    w["f"].sql("update monitor set event_due_at = now() where monitor_id = %s", mid)
    _job("monitor-tick")
    _job("monitor-tick")
    assert len(_claim(w)) == 1 and _due(w, mid) is None


def test_a_file_whose_text_arrives_later_is_looked_at_again(w, tx):
    from session_svc.automation.events.emitting import emit

    room = _room(w)
    m = _create(w, room)
    _check(w, m, 12.4)
    art = _upload(w, room, "scan.pdf", "page being read")
    _job("monitor-events")
    assert _due(w, m["monitor_id"]) is None
    with tx() as conn:
        conn.execute(
            "update space_file_chunk set text = 'Northwind Logistics: headroom 9%%' where artifact_id = %s",
            (art,),
        )
        emit(conn, "file.text_ready", ref_id=art, space_id=room)
    _job("monitor-events")
    assert _due(w, m["monitor_id"]) is not None


def test_daily_limit(w):
    m = _create(w, _room(w), daily_limit=2)
    _check(w, m, 12.4)
    _check(w, m, 12.4, claim=False)
    r = _act(w, m["monitor_id"], "check")
    assert r.status_code == 429 and "2 checks for today" in r.json()["detail"]
    w["f"].sql("update monitor set event_due_at = now() where monitor_id = %s", m["monitor_id"])
    _job("monitor-tick")
    assert _claim(w) == [] and _due(w, m["monitor_id"]) > datetime.now(UTC) + timedelta(minutes=30)
    assert _get(w, m["monitor_id"])["at_daily_limit"] is True


def test_new_uploads_are_reported_once_without_a_run(w):
    room = _room(w, w["bo"])
    m = _create(w, room, tell="everyone", **NEWS)
    assert m["checking"] is False and _claim(w) == []
    n = len(_told(w, w["ada"]))
    _upload(
        w, room, "q3 certificate.pdf", "Compliance certificate. Northwind reports headroom of 9%.", by=w["bo"]
    )
    _upload(w, room, "lunch.pdf", "Sandwiches")
    _job("monitor-events")
    assert [t["body"] for t in _told(w, w["ada"])[n:]] == [
        "A new document mentions Northwind Logistics: q3 certificate.pdf"
    ]
    assert _told(w, w["bo"])[-1:] == [] or "q3 certificate" not in _told(w, w["bo"])[-1]["body"]
    (alert,) = _get(w, m["monitor_id"])["alerts"]
    assert (
        alert["evidence"]["page"] == 2
        and "Northwind reports" in alert["evidence"]["quote"]
        and _claim(w) == []
    )


def test_many_files_at_once_are_one_message_and_a_failed_message_is_sent_later(w, monkeypatch):
    from session_svc.monitors import event_triggers as monitor_events

    room = _room(w, w["bo"])
    m = _create(w, room, tell="everyone", post_in_room=True, **NEWS)
    n = len(_told(w, w["ada"]))
    for i in range(6):
        _upload(w, room, f"report {i}.pdf", f"Northwind update {i}.", by=w["bo"])
    send, calls = monitor_events.raise_alerts, []

    def down_once(conn, monitor, *a, **kw):
        if monitor["monitor_id"] == m["monitor_id"]:
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("can't tell anyone right now")
        return send(conn, monitor, *a, **kw)

    monkeypatch.setattr(monitor_events, "raise_alerts", down_once)
    _job("monitor-events")
    assert _told(w, w["ada"])[n:] == []
    waiting = w["f"].sql(
        "update domain_event_failure f set next_try_at = now() from domain_event e "
        "where f.event_id = e.event_id and f.consumer = 'monitors' and f.status = 'retry' and e.space_id = %s returning 1",
        room,
    )
    assert len(waiting) == 6
    _job("monitor-events")
    (told,) = _told(w, w["ada"])[n:]
    assert all(f"report {i}.pdf" in told["body"] for i in range(6))
    msgs = w["s"].get(f"/v1/spaces/{room}/messages", params={"viewer": w["ada"]}).json()
    assert len([x for x in msgs if (x["body"] or {}).get("monitor_id") == m["monitor_id"]]) == 1
    assert not w["f"].sql(
        "select 1 from domain_event_failure join domain_event using (event_id) where consumer = 'monitors' and space_id = %s",
        room,
    )
