from __future__ import annotations

import json

import pytest

from tests.automation.workflows.helpers import _BUS_EVENT_FIELDS, _cancel, _ingest, _wf
from tests.conftest import ok


def test_a_persons_own_workflow_fires_only_on_what_they_did_themselves(wf_env):
    """Events of the platform's own are read straight from `domain_event`: who did it is still worked out, so one
    person's workflow never runs on another's message or upload."""
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus
    from session_svc.automation.events import emitting

    s, cf, div_space_id = wf_env["s"], wf_env["cf"], wf_env["div_space_id"]
    trigger = {
        "kind": "event",
        "event_pattern": "document.added,room.message_posted",
        "concurrency_mode": "queue",
    }
    mine = {
        who: _wf(s, actor=who, name=f"Own events of {who}", scope="user", triggers=[trigger])
        for who in ("wf_alice", "wf_bob")
    }
    home = {who: wf["space_id"] for who, wf in mine.items()}
    assert home["wf_alice"] != home["wf_bob"]

    def fired(who: str) -> list[str]:
        """The events that started a run of this person's workflow, by what they refer to."""
        wf_runs = ok(s.get(f"/v1/workflows/{mine[who]['workflow_id']}/runs", params={"viewer": who}))
        ids = [i for r in wf_runs for i in r["event_ids"]]
        return sorted(
            r["ref_id"] for r in cf.sql("select ref_id from domain_event where bus_event_id = any(%s)", ids)
        )

    with cf.tx() as conn:
        emitting.emit(conn, "document.added", ref_id="own_alice", actor="wf_alice")
        emitting.emit(conn, "document.added", ref_id="own_feed")
        emitting.emit(
            conn, "message.posted", ref_id="own_bob_in_alices", space_id=home["wf_alice"], actor="wf_bob"
        )
        emitting.emit(
            conn, "message.posted", ref_id="own_alice_in_alices", space_id=home["wf_alice"], actor="wf_alice"
        )
        emitting.emit(conn, "message.posted", ref_id="own_shared", space_id=div_space_id, actor="wf_alice")
    with cf.tx() as conn:
        assert dispatch_event_bus(conn) == 4
    assert fired("wf_alice") == ["own_alice", "own_alice_in_alices", "own_feed"]
    assert fired("wf_bob") == ["own_feed"]
    named = cf.sql(
        "select ref_id from domain_event where ref_id like 'own\\_%%' and bus_event_id is not null order by ref_id"
    )
    assert [r["ref_id"] for r in named] == ["own_alice", "own_alice_in_alices", "own_feed"]
    run = ok(s.get(f"/v1/workflows/{mine['wf_bob']['workflow_id']}/runs", params={"viewer": "wf_bob"}))[0]
    prompt = cf.sql("select prompt from agent_launch where launch_id = %s", run["launch_id"])[0]["prompt"]
    assert (
        '"type": "document.added"' in prompt
        and '"subject": "own_feed"' in prompt
        and '"source": "internal"' in prompt
    )
    for wf in mine.values():
        s.patch(
            f"/v1/workflows/{wf['workflow_id']}", json={"actor": wf["owner_principal_id"], "enabled": False}
        )


def test_nothing_from_outside_reaches_the_readers_of_the_platforms_own_events(wf_env, monkeypatch):
    """An agent or a webhook may call its event `task.finished` or `message.posted`. It is still an event from outside:
    notifications, checks, monitors and run results never read it, and no trigger for the room's events fires on it."""
    import psycopg
    from session_svc.app import db
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus
    from session_svc.automation.events import draining
    from session_svc.automation.jobs import run_job
    from session_svc.monitors.event_triggers import _MONITOR_EVENT_KINDS
    from session_svc.notifications.event_notices.common import KINDS as NOTIFY_KINDS

    s, cf, div_space_id = wf_env["s"], wf_env["cf"], wf_env["div_space_id"]
    readers = {
        "notification-events": "notifications",
        "verify-new-answers": "verification",
        "monitor-events": "monitors",
        "launch-outcomes": "launch-outcomes",
    }
    probes = {
        "spoof_notify": NOTIFY_KINDS,
        "spoof_monitors": set(_MONITOR_EVENT_KINDS),
        "spoof_results": {"task.finished"},
        "spoof_checks": {"message.posted"},
        "spoof_named": {"bus.external"},
        "spoof_all": None,
    }
    for job in readers:
        run_job(db, job)
    with cf.tx() as conn:
        for probe in (*probes, "spoof_bus"):
            draining.drain(conn, probe)

    s.post(
        "/v1/event-sources",
        json={
            "actor": "wf_admin",
            "source_id": "spoof_feed",
            "display_name": "Spoof feed",
            "kind": "webhook",
            "auth_mode": "hmac_sha256",
            "signature_header": "X-Feed-Sig",
        },
    )
    s.put(
        "/v1/event-sources/spoof_feed/secret", json={"actor": "wf_admin", "secret": "spoof_feed_secret_2026"}
    )
    listener = _wf(
        s,
        name="Room listener",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        triggers=[
            {
                "kind": "event",
                "event_pattern": "room.*,approval.*,workflow.*,message.posted",
                "source_filter": "internal",
                "concurrency_mode": "queue",
            }
        ],
    )
    task = cf.task(div_space_id, "wf_alice")
    emit = lambda **body: s.post("/v1/bus-events/emit", json={"payload": {"status": "done"}, **body})
    for kind in ("task.finished", "message.posted", "file.uploaded"):
        sent = ok(emit(task_id=task["task_id"], event_type=kind, subject_ref="spoof"))
        assert (
            sent["duplicate"] is False
            and sent["event_type"] == kind
            and sent["bus_event_id"].startswith("bev_")
        )
        hook = json.dumps({"event_type": kind, "id": "spoof", "space_id": div_space_id}).encode()
        assert (
            ok(_ingest(s, "spoof_feed", hook, header="X-Feed-Sig", secret="spoof_feed_secret_2026"))[
                "event_type"
            ]
            == kind
        )
    assert emit(task_id=task["task_id"], event_type="room.message_posted").status_code == 400
    assert emit(event_type="deal.signed", space_id=div_space_id).status_code == 400
    rows = cf.sql(
        "select kind, source_id, bus_event_type, trust_level from domain_event where subject_ref = 'spoof'"
    )
    assert len(rows) == 6 and {(r["kind"], r["trust_level"]) for r in rows} == {
        ("bus.external", "external_untrusted")
    }
    assert {r["source_id"] for r in rows} == {"agent", "spoof_feed"}

    for kind, source, own_type in (
        ("message.posted", "agent", ""),
        ("message.posted", "agent", "message.posted"),
        ("bus.external", "internal", ""),
        ("bus.external", "agent", ""),
    ):
        with pytest.raises(psycopg.errors.CheckViolation), cf.tx() as conn:
            conn.execute(
                "insert into domain_event (kind, source_id, bus_event_type) values (%s, %s, %s)",
                (kind, source, own_type),
            )

    seen: dict[str, list[dict]] = {}
    real = draining.drain

    def watched(conn, consumer, **kw):
        got = real(conn, consumer, **kw)
        assert consumer not in readers.values() or not kw.get("include_external", False)
        seen.setdefault(consumer, []).extend(got)
        return got

    monkeypatch.setattr(draining, "drain", watched)
    for job in readers:
        run_job(db, job)
    assert set(seen) >= set(readers.values())
    assert all(
        e["source_id"] == "internal" and e["kind"] != "bus.external" for got in seen.values() for e in got
    )
    monkeypatch.setattr(draining, "drain", real)
    with cf.tx() as conn:
        for probe, kinds in probes.items():
            assert not [
                e for e in draining.drain(conn, probe, kinds=kinds) if e["source_id"] != "internal"
            ], probe
        got = draining.drain(conn, "spoof_bus", kinds={"bus.external"}, include_external=True)
        assert sorted(e["bus_event_type"] for e in got if e["subject_ref"] == "spoof") == sorted(
            ["task.finished", "message.posted", "file.uploaded"] * 2
        )

    with cf.tx() as conn:
        dispatch_event_bus(conn)
    assert ok(s.get(f"/v1/workflows/{listener['workflow_id']}/runs", params={"viewer": "wf_admin"})) == []
    listed = [
        e
        for e in ok(s.get("/v1/bus-events", params={"viewer": "wf_admin", "limit": 100}))
        if e["subject_ref"] == "spoof"
    ]
    assert len(listed) == 6 and {e["source_id"] for e in listed} == {"agent", "spoof_feed"}
    assert all(e["dispatched"] and set(e) == _BUS_EVENT_FIELDS for e in listed)
    _cancel(s, task["task_id"])
    s.patch(f"/v1/workflows/{listener['workflow_id']}", json={"actor": "wf_admin", "enabled": False})
    s.delete("/v1/event-sources/spoof_feed", params={"actor": "wf_admin"})
