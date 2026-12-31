from __future__ import annotations

import pytest
from fastapi.routing import APIRoute

from tests.identity.membership.helpers import WEBHOOK


def test_the_audit_log_filters_by_operation_and_holds_no_webhook_address(apps, w):
    from session_svc.app import db

    s, base, comp = apps["session"], w.group("base"), w.person("comp", compliance=True)
    _, adm, room = w.division_room(base)
    b = w.bind(adm, room, webhook_url=WEBHOOK + "SECRETTOKEN")
    for op in ("insert", "INSERT"):
        got = w.ok(
            s.get(
                "/v1/audit/events",
                params={"actor": comp, "stream": "channel_binding", "op": op, "record_id": b["binding_id"]},
            )
        )["events"]
        assert len(got) == 1 and got[0]["record"]["has_webhook"] is True
    stored = db.all(
        "select record::text as r from audit_event where stream = 'channel_binding' and record_id = %s",
        b["binding_id"],
    )
    assert stored and not any("SECRETTOKEN" in x["r"] for x in stored)


def test_the_label_rule_in_sql_is_the_label_rule(apps, w):
    from conclave_labels import Audience, permitted_label_ids
    from conclave_policy import flow_allowed, groups_of, load_catalog, viewer_permitted, who_cannot_read
    from session_svc.app import db

    g = [w.group(f"g{i}") for i in range(4)]
    combos = [
        ([], []),
        ([g[0]], []),
        ([g[0], g[1]], []),
        ([], [g[0], g[2]]),
        ([g[1]], [g[2], g[3]]),
        ([g[3]], [g[0]]),
    ]
    ids = [
        apps["policy"].post("/v1/labels:intern", json={"all_of": a, "any_of": o}).json()["label_id"]
        for a, o in combos
    ]
    for i, held in enumerate(([], [g[0]], [g[0], g[1]], [g[1], g[2]], [g[0], g[3]], g)):
        pid = w.person(f"p{i}", *held)
        ids.append(
            apps["policy"]
            .post("/v1/labels:intern", json={"all_of": [], "any_of": [f"user:{pid}"]})
            .json()["label_id"]
        )
        with db.tx() as conn:
            want = permitted_label_ids(load_catalog(conn), Audience.participants([groups_of(conn, pid)]))
            assert viewer_permitted(conn, pid) == want
            for lid in ids:
                assert (
                    flow_allowed(conn, [lid], [pid])
                    == (lid in want)
                    == (not who_cannot_read(conn, [pid], [lid]))
                )
            assert not flow_allowed(conn, [2_000_000_000], [pid]) and who_cannot_read(
                conn, [pid], [2_000_000_000]
            ) == {pid}


def test_data_servers_cannot_read_as_a_person():
    """Routes that name a person or show a room are for the app. A new one on ``ServiceCaller`` fails here."""
    from broker_svc.app import app as broker
    from conclave_service import ServiceCaller
    from session_svc.app import app as session

    people = {"viewer", "principal_id", "actor"}
    task_scoped = {
        "/v1/principals/{principal_id}",
        "/v1/artifacts/{artifact_id}",
        "/v1/tasks/{task_id}",
    }
    open_routes = [
        r.path
        for app in (session, broker)
        for r in app.routes
        if isinstance(r, APIRoute)
        and any(d.call is ServiceCaller.dependency for d in r.dependant.dependencies)
        and people & {p.name for p in (*r.dependant.query_params, *r.dependant.path_params)}
    ]
    assert set(open_routes) <= task_scoped


def test_only_the_app_may_name_the_person_it_reads_for(monkeypatch):
    import conclave_service
    from conclave_db.service_auth import ServiceIdentity
    from fastapi import HTTPException

    monkeypatch.setattr(conclave_service._auth, "mode", "k8s")
    conclave_service.require_app_caller(ServiceIdentity("conclave-edge-api", "edge"))
    for name, ns in (
        ("conclave-data", "data"),
        ("conclave-sandbox-mcp", "sandbox"),
        ("conclave-edge-api", "data"),
    ):
        with pytest.raises(HTTPException):
            conclave_service.require_app_caller(ServiceIdentity(name, ns))


def test_people_cannot_make_a_division_space_around_its_administrators(apps, w):
    s, base = apps["session"], w.group("base")
    div, _, _ = w.division_room(base)
    body = {
        "kind": "division",
        "name": "Forged",
        "created_by": w.person("ben", base),
        "division_id": div,
        "admission": [[base]],
    }
    assert s.post("/v1/spaces", json=body, headers={"X-Conclave-Service": "edge"}).status_code == 403


def test_settings_saved_from_an_old_form_are_refused_only_where_both_changed(apps, w):
    s = apps["session"]
    boss = w.person("boss")
    w.role(boss, "platform_admin")

    def save(base: int, **what):
        return s.post(
            "/v1/config/platform", json={"actor": boss, "reason": "test", "base_version": base, **what}
        )

    old = w.ok(s.get("/v1/config/platform"))
    seen, turns, seconds = old["version"], old["max_subagent_turns"], old["max_task_runtime_seconds"]
    more_turns, more_seconds = (41 if turns != 41 else 42), (1900 if seconds != 1900 else 2000)
    try:
        w.ok(save(seen, max_subagent_turns=more_turns))
        assert save(seen, max_subagent_turns=more_turns + 1).status_code == 409
        done = w.ok(save(seen, max_subagent_turns=turns, max_task_runtime_seconds=more_seconds))
        assert (done["max_subagent_turns"], done["max_task_runtime_seconds"]) == (more_turns, more_seconds)
        w.ok(s.put("/v1/spend/caps", json={"actor": boss, "scope_id": "*", "monthly_usd": 4321.5}))
        after = w.ok(save(done["version"], max_subagent_turns=more_turns + 2))
        assert after["version"] > done["version"] + 1 and "firm_monthly_spend_cap_usd" not in after
        assert w.ok(s.get("/v1/spend", params={"viewer": boss}))["caps"]["*"] == 4321.5
        assert "firm_monthly_spend_cap_usd" not in w.ok(s.get("/v1/config/platform"))
        assert save(10**9, max_subagent_turns=turns).status_code == 409
    finally:
        w.ok(s.put("/v1/spend/caps", json={"actor": boss, "scope_id": "*", "monthly_usd": None}))
        latest = w.ok(s.get("/v1/config/platform"))["version"]
        w.ok(save(latest, max_subagent_turns=turns, max_task_runtime_seconds=seconds))


def test_a_service_is_ready_once_it_has_reached_its_database():
    from conclave_service import create_app
    from fastapi.testclient import TestClient

    problems = [RuntimeError("no database")]

    def ready():
        if problems:
            raise problems[0]

    c = TestClient(create_app("probe", ready=ready))
    assert c.get("/readyz").status_code == 503 and c.get("/healthz").status_code == 200
    problems.clear()
    assert c.get("/readyz").status_code == 200
    problems.append(RuntimeError("restarting"))
    assert c.get("/readyz").status_code == 200


def test_a_second_different_decision_is_not_reported_as_recorded(apps, w):
    s = apps["session"]
    ann = w.person("ann")
    t = w.task(f"personal_{ann}", ann)
    a = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:q",
                "summary": {"to": ["x@corp.example"], "subject": "s", "body": "b"},
            },
        )
    )
    path = f"/v1/approvals/{a['approval_id']}/decide"
    assert w.ok(s.post(path, json={"principal_id": ann, "allow": True}))["status"] == "approved"
    assert w.ok(s.post(path, json={"principal_id": ann, "allow": True}))["status"] == "approved"
    late = s.post(path, json={"principal_id": ann, "allow": False})
    assert late.status_code == 409 and "not recorded" in late.json()["detail"]


def test_open_rooms_hear_of_approvals_and_notices_at_once(apps, w, monkeypatch):
    """The web app reloads a room when told to, so whatever appears in one has to be announced."""
    from session_svc.live.hub.live_hub import hub

    heard, real = [], hub.publish_space_event
    monkeypatch.setattr(
        hub, "publish_space_event", lambda sid, kind, **k: (heard.append((sid, kind)), real(sid, kind, **k))
    )
    s = apps["session"]
    ann, ben = w.person("ann"), w.person("ben")
    room = w.room(ann)
    assert (room, "message") in heard
    t = w.task(room, ann)
    heard.clear()
    a = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:q",
                "summary": {"to": ["x@corp.example"], "subject": "s", "body": "b"},
            },
        )
    )
    assert (room, "message") in heard
    heard.clear()
    w.ok(s.post(f"/v1/approvals/{a['approval_id']}/decide", json={"principal_id": ann, "allow": True}))
    assert (room, "approval") in heard
    heard.clear()
    w.ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": ben, "added_by": ann}))
    assert (room, "message") in heard
