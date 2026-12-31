from __future__ import annotations

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    HEADROOM,
    _act,
    _add_member,
    _check,
    _claim,
    _create,
    _finish,
    _get,
    _lead,
    _read_record,
    _reads,
    _room,
    _told,
)


def test_an_agent_sets_one_up_and_waits_if_it_read_anything(w):
    room, s = _room(w, w["bo"]), w["s"]
    task = _lead(w, room)
    r = s.post(f"/v1/tasks/{task}/monitors", json={**HEADROOM, "call_id": "call-1"}).json()
    assert (r["state"], r["needs_confirmation"]) == ("watching", False)
    assert (
        s.post(f"/v1/tasks/{task}/monitors", json={**HEADROOM, "call_id": "call-1"}).json()["monitor_id"]
        == r["monitor_id"]
    )

    task = _lead(w, room)
    _read_record(w, task, 9.1)
    reading = {
        "subject": "Northwind Logistics",
        "figure": "Covenant headroom",
        "value": "9.1",
        "unit": "%",
        "server": "store1",
        "source_id": "exp-northwind",
        "field": "headroom",
    }
    r = s.post(f"/v1/tasks/{task}/monitors", json={**HEADROOM, "readings": [reading]}).json()
    assert (r["state"], r["needs_confirmation"], r["link"]) == (
        "confirm",
        True,
        f"/monitors/{r['monitor_id']}",
    )
    assert r["first_readings"][0]["value"] == "9.1%" and r["first_readings"][0]["already_true"] == [
        "Any figure is below 10%"
    ]
    mid = r["monitor_id"]
    m = _get(w, mid)
    assert m["source_task_id"] == task and m["next_check_at"] is None
    n = len(_told(w, w["ada"]))
    assert _act(w, mid, "confirm", w["bo"]).status_code == 403
    assert (
        _act(w, mid, "confirm").json()["state"] == "watching" and _act(w, mid, "confirm").status_code == 409
    )
    _claim(w)
    assert len(_told(w, w["ada"])) == n

    bad = s.post(
        f"/v1/tasks/{task}/monitors", json={**HEADROOM, "conditions": [{"type": "below", "limit": "low"}]}
    )
    assert bad.status_code == 400 and "isn't a limit" in bad.json()["detail"]
    assert (
        s.post(f"/v1/tasks/{task}/monitors", json={**HEADROOM, "tell_people": [w["cy"]]}).status_code == 400
    )


def test_an_agent_lists_what_the_room_may_see_and_may_not_pause_after_reading(w):
    room, s = _room(w, w["bo"]), w["s"]
    m = _create(w, room)
    _check(w, m, 9.1)
    task = _lead(w, room)
    (got,) = s.get(f"/v1/tasks/{task}/monitors").json()["monitors"]
    assert got["latest"] == ["Northwind Logistics: Covenant headroom 9.1%"] and got["breaches"] == 1
    assert s.get(f"/v1/tasks/{task}/label-set").json()["label_ids"] == [w["label"]]
    assert s.post(f"/v1/tasks/{task}/monitors/{m['monitor_id']}/pause").json()["state"] == "paused"

    ok(_act(w, m["monitor_id"], "resume"))
    task = _lead(w, room)
    _read_record(w, task, 9.1)
    r = s.post(f"/v1/tasks/{task}/monitors/{m['monitor_id']}/pause")
    assert r.status_code == 403 and "pause it themselves" in r.json()["detail"]
    assert s.post(f"/v1/tasks/{_lead(w, room, w['bo'])}/monitors/{m['monitor_id']}/pause").status_code == 403

    _add_member(w, room, w["dee"])
    task = _lead(w, room)
    assert s.get(f"/v1/tasks/{task}/monitors").json() == {"monitors": [], "label_ids": []}
    assert s.post(f"/v1/tasks/{task}/monitors/{m['monitor_id']}/pause").status_code == 404


def test_compliance_queries_do_not_show_private_monitors(w):
    s = w["s"]
    m = _create(w, _room(w), name=f"Project Zephyr{w['tag']} covenant")
    _check(w, m, 7.8432197)
    boss = w["f"].principal("comp", "Comp", is_compliance=True)
    w["f"].role(boss, "compliance_admin")
    r = s.get("/v1/audit/events", params={"actor": boss, "record_id": m["monitor_id"]})
    assert r.status_code == 200 and r.json()["events"] and "Zephyr" not in r.text
    assert s.get("/v1/audit/events", params={"actor": boss, "q": f"Zephyr{w['tag']}"}).json()["events"] == []
    for stream in ("monitor_reading", "monitor_alert", "agent_launch"):
        page = s.get("/v1/audit/events", params={"actor": boss, "stream": stream, "limit": 250}).json()[
            "events"
        ]
        mine = [e["record"] for e in page if e["record"].get("space_id") == m["space_id"]]
        assert mine and "7.8432197" not in str(
            [{k: v for k, v in rec.items() if not k.endswith("_at")} for rec in mine]
        )


def test_a_watchlist_marks_each_breach_and_tells_people_once_for_all(w):
    m = _create(
        w,
        _room(w),
        name="Leverage watch",
        subjects=["Northwind Logistics", "Harbor Utilities", "Kestrel Pharma"],
        figures=[{"name": "Net leverage"}],
        conditions=[
            {"type": "above", "limit": "4.5x"},
            {"type": "above", "limit": "3x", "subject": "harbor utilities"},
        ],
    )
    n = len(_told(w, w["ada"]))
    (c,) = _claim(w)
    readings = []
    for subj, value in zip(m["subjects"], (4.8, 3.2, None), strict=True):
        entry = {"subject": subj["id"], "figure": m["figures"][0]["id"], "status": "not_available"}
        if value:
            ref = f"cov-{subj['id']}"
            _reads(
                w,
                c["task_id"],
                "store1",
                {
                    "object_ref": ref,
                    "evidence": {
                        "kind": "sql_row",
                        "title": subj["name"],
                        "fields": {"issuer": subj["name"], "leverage": value},
                    },
                },
            )
            entry |= {
                "status": "found",
                "server": "store1",
                "source_id": ref,
                "field": "leverage",
                "unit": "x",
            }
        readings.append(entry)
    _finish(w, c["task_id"], readings)
    (new,) = _told(w, w["ada"])[n:]
    assert new["body"].splitlines() == [
        "Northwind Logistics: Net leverage is 4.8x, above the 4.5x limit",
        "Harbor Utilities: Net leverage is 3.2x, above the 3x limit",
    ]
    d = _get(w, m["monitor_id"])
    assert [(x["shown"], len(x["breached"])) for x in d["latest"]] == [("4.8x", 1), ("3.2x", 1), ("", 0)]
    assert d["breaches"] == 2 and d["state"] == "attention"


def test_a_check_whose_run_vanished_does_not_block_the_next(w):
    m = _create(w, _room(w))
    w["f"].sql(
        "update monitor_check set created_at = now() - interval '4 hours' where monitor_id = %s",
        m["monitor_id"],
    )
    (row,) = w["f"].sql(
        "select check_id from monitor_check where monitor_id = %s and status = 'running'", m["monitor_id"]
    )
    r = w["s"].post(f"/v1/supervised/monitor/{row['check_id']}/tend")
    assert r.json() == {"again_in": None}
    d = _get(w, m["monitor_id"])
    assert d["checking"] is False and d["last_check"]["status"] == "failed"
    _check(w, m, 12.4, claim=False)
