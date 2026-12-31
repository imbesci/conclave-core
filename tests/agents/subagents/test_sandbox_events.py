from __future__ import annotations

import threading
from datetime import datetime
from importlib import resources

from tests.agents.subagents.helpers import child, deliver, lead
from tests.conftest import ok


def record(cf, task, event_kind="sandbox.created", **extra):
    body = {"task_id": task, "session_id": "pys_1", "session_kind": "sub", "event_kind": event_kind, **extra}
    return cf.s.post("/v1/sandbox-audit", json=body)


def test_sandbox_events_take_their_scope_from_the_task_and_reach_the_audit_trail(cf, world):
    root = lead(cf, world)
    kid = child(cf, world, root)
    made = ok(
        record(
            cf, kid, sandbox_id="sbx_1", detail={"restored": 2}, space_id="elsewhere", root_task_id="t_forged"
        )
    )
    row = cf.sql("select * from sandbox_audit_event where event_id = %s", made["event_id"])[0]
    assert (row["space_id"], row["epoch"], row["task_id"], row["root_task_id"]) == (
        world["room"],
        1,
        kid,
        root,
    )
    assert row["detail"] == {"restored": 2}

    trail = cf.sql(
        "select op, record from audit_event where stream = 'sandbox_audit_event' and record_id = %s",
        made["event_id"],
    )
    assert len(trail) == 1 and trail[0]["record"]["sandbox_id"] == "sbx_1"


def test_a_sandbox_event_sent_twice_is_kept_once(cf, world):
    root = lead(cf, world)
    session, number = cf.uid("pys"), 7

    def send(**extra):
        return ok(
            record(
                cf,
                root,
                **{"session_id": session, "source_event_id": number, "detail": {"files": 1}, **extra},
            )
        )["event_id"]

    first = send()
    assert send() == first == send(detail={"files": 2}), "whatever comes later under the same number"
    rows = cf.sql("select event_id, detail from sandbox_audit_event where session_id = %s", session)
    assert rows == [{"event_id": first, "detail": {"files": 1}}]
    trail = cf.sql("select 1 from audit_event where stream = 'sandbox_audit_event' and record_id = %s", first)
    assert len(trail) == 1, "nothing is added to the audit trail either"

    assert send(session_id=cf.uid("pys_new")) != first and send(source_event_id=8) != first
    assert send(source_event_id=None) != send(source_event_id=None)
    assert record(cf, root, source_event_id=0).status_code == 422


def test_a_sandbox_event_keeps_the_time_it_happened(cf, world):
    comp = cf.principal("comp", is_compliance=True)
    root = lead(cf, world)
    kid = child(cf, world, root)
    early, late = "2026-01-02T03:04:05.678901+00:00", "2026-01-02T05:04:05+02:00"
    session = {"session_id": cf.uid("pys"), "sandbox_id": cf.uid("sbx")}

    now = ok(record(cf, kid, "sandbox.stopped", source_event_id=3, **session))["event_id"]
    second = ok(record(cf, kid, "sandbox.created", source_event_id=2, occurred_at=early, **session))[
        "event_id"
    ]
    first = ok(record(cf, root, "session.opened", source_event_id=1, occurred_at=late, **session))["event_id"]
    again = {"source_event_id": 1, "occurred_at": "2026-02-02T00:00:00Z", **session}
    assert ok(record(cf, root, "session.opened", **again))["event_id"] == first

    rows = {
        r["event_id"]: r for r in cf.sql("select * from sandbox_audit_event where root_task_id = %s", root)
    }
    assert rows[second]["occurred_at"] == datetime.fromisoformat(early)
    assert rows[first]["occurred_at"] == datetime.fromisoformat(late), "the first report counts"
    assert rows[first]["created_at"] > rows[first]["occurred_at"]
    assert rows[now]["occurred_at"] == rows[now]["created_at"], "without a time it is now"

    details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))["sandbox_events"]
    assert [e["event_id"] for e in details] == [first, second, now], "in the order it happened"
    assert all(e["occurred_at"] and e["created_at"] for e in details)
    nodes = {
        n["id"]: n
        for n in ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "task_id": root}))["nodes"]
    }
    for node in (f"session:{session['session_id']}", f"sandbox:{session['sandbox_id']}"):
        assert datetime.fromisoformat(nodes[node]["occurred_at"]) == rows[first]["occurred_at"]
    (event,) = ok(cf.s.get("/v1/audit/events", params={"actor": comp, "record_id": first}))["events"]
    assert datetime.fromisoformat(event["record"]["occurred_at"]) == rows[first]["occurred_at"]

    assert record(cf, root, occurred_at="2026-01-02T03:04:05").status_code == 422, "a time needs a zone"


def test_sandbox_events_of_the_same_moment_keep_the_order_of_their_numbers(cf, world):
    root, when = lead(cf, world), "2026-01-02T03:04:05Z"
    session = cf.uid("pys")
    made = {}
    for number in (None, 3, 10, 1, 2):
        made[number] = ok(
            record(
                cf,
                root,
                session_id=session,
                sandbox_id=f"{session}_{number}",
                source_event_id=number,
                occurred_at=when,
            )
        )["event_id"]
    expected = [1, 2, 3, 10, None]

    details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))["sandbox_events"]
    assert [e["event_id"] for e in details] == [made[n] for n in expected]
    nodes = ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "task_id": root}))["nodes"]
    assert [n["id"] for n in nodes if n["kind"] == "sandbox"] == [f"sandbox:{session}_{n}" for n in expected]


def test_a_database_from_before_occurred_at_is_brought_up_to_date(cf):
    migrations = resources.files("conclave_db").joinpath("migrations")
    fix = migrations.joinpath("0039_sandbox_audit_occurred_at.sql").read_text()

    def shape(conn, schema):
        columns = conn.execute(
            """select column_name, data_type, is_nullable, column_default from information_schema.columns
               where table_schema = %s and table_name = 'sandbox_audit_event'""",
            (schema,),
        ).fetchall()
        indexes = conn.execute(
            "select indexname, replace(indexdef, schemaname || '.', '') as def from pg_indexes"
            " where schemaname = %s and tablename = 'sandbox_audit_event'",
            (schema,),
        ).fetchall()
        return {r["column_name"]: r for r in columns}, {r["indexname"]: r["def"] for r in indexes}

    old = cf.uid("before")
    with cf.tx() as conn:
        fresh = shape(conn, "public")
        conn.execute(fix)
        assert shape(conn, "public") == fresh, "nothing to do where 0038 made it"

        conn.execute(f"create schema {old}")
        conn.execute(f"set local search_path to {old}")
        conn.execute(
            """create table sandbox_audit_event (
                 event_id text primary key, space_id text not null, root_task_id text not null, source_event_id bigint,
                 created_at timestamptz not null default now())"""
        )
        conn.execute(
            "create index sandbox_audit_event_root_idx on sandbox_audit_event (root_task_id, created_at)"
        )
        conn.execute(
            "insert into sandbox_audit_event (event_id, space_id, root_task_id) values ('e1', 's', 't')"
        )
        for _ in range(2):
            conn.execute(fix)
            columns, indexes = shape(conn, old)
            assert columns["occurred_at"] == fresh[0]["occurred_at"]
            name = "sandbox_audit_event_root_occurred_idx"
            assert indexes[name] == fresh[1][name] and "(root_task_id, occurred_at)" in indexes[name]
            assert "sandbox_audit_event_root_idx" not in indexes
        assert conn.execute("select occurred_at from sandbox_audit_event").fetchone()["occurred_at"]
        conn.rollback()


def test_a_sandbox_event_sent_twice_at_once_is_kept_once(cf, world):
    root, session = lead(cf, world), cf.uid("pys")
    got: list = []
    threads = [
        threading.Thread(
            target=lambda: got.append(ok(record(cf, root, session_id=session, source_event_id=1))["event_id"])
        )
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(got) == 8 and len(set(got)) == 1
    assert len(cf.sql("select 1 from sandbox_audit_event where session_id = %s", session)) == 1


def test_sandbox_events_must_be_well_formed(cf, world):
    root = lead(cf, world)
    assert record(cf, "t_none").status_code == 404
    assert record(cf, root, "Something else").status_code == 422
    assert record(cf, root, session_kind="other").status_code == 422
    assert record(cf, root, detail={"x": "y" * 5000}).status_code == 422
    assert record(cf, root, detail={"x": "a\x00b"}).status_code == 400
    assert record(cf, root, sandbox_id="a\x00b").status_code == 400


def test_only_the_sandbox_service_records_sandbox_events(cf, world, monkeypatch):
    import conclave_service
    from conclave_db.service_auth import ServiceIdentity

    root = lead(cf, world)
    monkeypatch.setattr(conclave_service._auth, "mode", "k8s")
    for (namespace, name), expected in {
        ("data", "conclave-data"): 403,
        ("sandbox", "conclave-sandbox-mcp"): 200,
    }.items():
        who = ServiceIdentity(name=name, namespace=namespace)
        monkeypatch.setattr(conclave_service._auth, "verify", lambda *_, who=who: who)
        assert record(cf, root).status_code == expected


def test_compliance_sees_sandbox_events_without_their_details(cf, world):
    comp = cf.principal("comp", is_compliance=True)
    root = lead(cf, world)
    made = ok(record(cf, root, "sandbox.seeded", detail={"paths": ["DEAL_CODENAME.xlsx"]}))
    r = ok(cf.s.get("/v1/audit/events", params={"actor": comp, "record_id": made["event_id"]}))
    (event,) = r["events"]
    assert event["record"]["event_kind"] == "sandbox.seeded" and event["record"]["task_id"] == root
    assert "detail" not in event["record"] and "DEAL_CODENAME" not in str(r)


def test_details_and_lineage_show_the_sandboxes_of_a_run(cf, world):
    root = lead(cf, world)
    kid = child(cf, world, root)
    ok(record(cf, root, "session.opened", session_id="pys_lead", session_kind="conversation"))
    ok(
        record(
            cf,
            root,
            "sandbox.created",
            session_id="pys_lead",
            session_kind="conversation",
            sandbox_id="sbx_lead",
        )
    )
    ok(record(cf, kid, "session.opened", session_id="pys_kid"))
    ok(
        record(
            cf,
            kid,
            "sandbox.seeded",
            session_id="pys_kid",
            sandbox_id="sbx_kid",
            parent_session_id="pys_lead",
        )
    )
    ok(record(cf, lead(cf, world), session_id="pys_other", sandbox_id="sbx_other"))

    details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))
    seen = [(e["task_id"], e["event_kind"], e["session_id"]) for e in details["sandbox_events"]]
    assert seen == [
        (root, "session.opened", "pys_lead"),
        (root, "sandbox.created", "pys_lead"),
        (kid, "session.opened", "pys_kid"),
        (kid, "sandbox.seeded", "pys_kid"),
    ]

    message = ok(deliver(cf, root))["message_id"]
    got = ok(cf.s.get("/v1/lineage", params={"viewer": world["ann"], "message_id": message}))
    nodes = {n["id"]: n["kind"] for n in got["nodes"]}
    assert nodes["session:pys_lead"] == nodes["session:pys_kid"] == "sandbox_session"
    assert nodes["sandbox:sbx_kid"] == "sandbox" and "sandbox:sbx_other" not in nodes
    edges = [(e["from"], e["to"], e["relation"]) for e in got["edges"]]
    for edge in [
        (f"task:{kid}", "session:pys_kid", "used_session"),
        (f"task:{kid}", "sandbox:sbx_kid", "ran_in"),
        ("session:pys_lead", "session:pys_kid", "seeded"),
    ]:
        assert edges.count(edge) == 1
