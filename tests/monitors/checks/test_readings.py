from __future__ import annotations

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    _act,
    _check,
    _claim,
    _create,
    _finish,
    _get,
    _read_record,
    _reading,
    _reads,
    _room,
    _told,
)


def test_from_a_sentence_to_an_alert_told_once(w):
    room = _room(w, w["bo"])
    m = _create(w, room, tell_people=[w["ada"], w["bo"]])
    assert (m["state"], m["checking"], m["schedule_text"], m["checks_per_month"]) == (
        "watching",
        True,
        "Every weekday at 8:00",
        22,
    )
    _check(w, m, 12.4)
    d = _get(w, m["monitor_id"])
    (cell,) = d["latest"]
    assert (cell["shown"], cell["breached"], d["last_check"]["status"]) == ("12.4%", [], "ok")
    assert cell["evidence"]["object_ref"] == "exp-northwind" and cell["evidence"]["quote"] == "headroom: 12.4"
    assert _told(w, w["ada"]) == []

    second = _check(w, m, 9.1, claim=False)
    assert (
        "exp-northwind" in second["prompt"]
        and "headroom" in second["prompt"]
        and "12.4" not in second["prompt"]
    )
    (alert,) = _told(w, w["bo"])
    assert alert["body"] == "Northwind Logistics: Covenant headroom fell from 12.4% to 9.1% (limit 10%)"
    assert (alert["title"], alert["severity"], alert["link"]) == (
        "Monitor alert: Northwind headroom",
        "alert",
        f"/monitors/{m['monitor_id']}",
    )
    _check(w, m, 8.7, claim=False)
    assert len(_told(w, w["bo"])) == 1

    d = _get(w, m["monitor_id"], w["bo"])
    assert [p["shown"] for p in d["history"][0]["points"]] == ["12.4%", "9.1%", "8.7%"]
    assert d["history"][0]["limits"] == [{"value": 10.0, "shown": "10%", "type": "below"}]
    assert d["breaches"] == 1 and len(d["alerts"]) == 1 and d["can_edit"] is False


def test_the_same_result_twice_changes_nothing(w, tx):
    from session_svc.monitors.checks.finishing import _on_check
    from session_svc.tasks.launches.outcomes import Outcome

    m = _create(w, _room(w))
    c = _check(w, m, 9.1)
    before = _get(w, m["monitor_id"])
    with tx() as conn:
        t = conn.execute("select * from task where task_id = %s", (c["task_id"],)).fetchone()
        for status in ("done", "failed"):
            _on_check(
                conn,
                Outcome(
                    "monitor.check",
                    t["purpose_ref"],
                    status,
                    t["space_id"],
                    w["ada"],
                    c["task_id"],
                    t["epoch"],
                    {"readings": []},
                    "late",
                ),
            )
    assert _get(w, m["monitor_id"]) == before and len(_told(w, w["ada"])) >= 1


def test_a_value_the_source_does_not_state_never_alerts(w):
    m = _create(w, _room(w), name="Unconfirmed")
    n = len(_told(w, w["ada"]))
    (c,) = _claim(w)
    _read_record(w, c["task_id"], 14)
    _reads(
        w,
        c["task_id"],
        "docs",
        {
            "object_ref": "memo-1#0",
            "evidence": {
                "kind": "passage",
                "doc_id": "memo-1",
                "title": "Harbor memo",
                "text": "Covenant headroom is 9% at Harbor.",
            },
        },
    )
    _finish(
        w,
        c["task_id"],
        [
            _reading(
                m, server="docs", source_id="memo-1", field="", value="9%", quote="Covenant headroom is 9%"
            )
        ],
    )
    d = _get(w, m["monitor_id"])
    assert (
        d["last_check"]["status"] == "attention" and "doesn't mention Northwind" in d["last_check"]["problem"]
    )
    assert d["latest"][0]["status"] == "unverified" and d["latest"][0]["breached"] == []
    for entry, why in (
        ({"source_id": "never-opened"}, "hadn't opened"),
        ({"field": "", "quote": "headroom: 3", "value": "3%"}, "isn't in the source"),
        ({"field": "", "quote": "Northwind Logistics headroom: 14", "value": "9%"}, "doesn't contain 9%"),
    ):
        ok(_act(w, m["monitor_id"], "check"))
        (c,) = _claim(w)
        _read_record(w, c["task_id"], 14)
        _finish(w, c["task_id"], [_reading(m, **entry)])
        assert why in _get(w, m["monitor_id"])["last_check"]["problem"]
    assert len(_told(w, w["ada"])) == n and _get(w, m["monitor_id"])["state"] == "attention"
    ok(_act(w, m["monitor_id"], "check"))
    (c,) = _claim(w)
    _read_record(w, c["task_id"], 14)
    _finish(w, c["task_id"], [_reading(m, value="2%")])
    d = _get(w, m["monitor_id"])
    assert (d["latest"][0]["shown"], d["state"]) == ("14%", "watching")


def test_older_figures_and_changed_units_are_not_compared(w):
    m = _create(
        w, _room(w), name="Stale", figures=[{"name": "Exposure"}], conditions=[{"type": "any_change"}]
    )
    n = len(_told(w, w["ada"]))

    def go(value, date):
        if not _get(w, m["monitor_id"])["checking"]:
            ok(_act(w, m["monitor_id"], "check"))
        (c,) = _claim(w)
        _read_record(w, c["task_id"], 0, extra={"exposure": value, "as_of": date})
        _finish(w, c["task_id"], [_reading(m, field="exposure", unit="USD", as_of=date)])
        return _get(w, m["monitor_id"])

    assert go(182_000_000, "2026-09-30")["latest"][0]["shown"] == "$182m"
    assert "older figure" in go(150_000_000, "2026-06-30")["last_check"]["problem"]
    assert "units may differ" in go(182_000, "2026-10-31")["last_check"]["problem"]
    assert len(_told(w, w["ada"])) == n
    d = go(190_000_000, "2026-11-30")
    assert d["latest"][0]["shown"] == "$190m" and "newer_problem" not in d["latest"][0]
    assert _told(w, w["ada"])[-1]["body"] == "Northwind Logistics: Exposure rose from $182m to $190m"
