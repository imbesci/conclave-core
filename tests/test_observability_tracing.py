"""Integration tests verifying W3C traceparent propagation, DB trace persistence, WORM audit _trace_id,
launch-queue trace handoff, broker token_mint_log trace_id, GUC clearing, and idle-job span suppression."""

from __future__ import annotations

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter


def test_core_end_to_end_w3c_trace_and_db_audit_persistence(apps, cf):
    from session_svc.app import db

    s = apps["session"]
    b = apps["broker"]
    p = apps["policy"]

    origin_tid = "6952be24aa11bb22cc33dd44ee55ff66"
    origin_tp = f"00-{origin_tid}-1234567890abcdef-01"
    hdrs = {"traceparent": origin_tp, "tracestate": "evil=should-be-dropped"}

    # 0. Ensure lead agent definition exists
    r_def = s.post("/v1/agent-definitions", json={"role": "lead", "version": 1, "tools": ["store1.search"]})
    assert r_def.status_code == 200

    # 1. Policy service extracts traceparent and echoes X-Trace-Id + traceparent
    grp = cf.group("obs_grp")
    r_pol = p.post("/v1/labels:intern", json={"all_of": [grp]}, headers=hdrs)
    assert r_pol.status_code == 200
    assert r_pol.headers["x-trace-id"] == origin_tid
    assert r_pol.headers["traceparent"].startswith(f"00-{origin_tid}-")

    # 2. Session service creates principal, space, task under origin_tid
    alice = cf.uid("p:obs_alice")
    r_p = s.post(
        "/v1/principals",
        json={"principal_id": alice, "display_name": "Alice Obs", "groups": [grp]},
        headers=hdrs,
    )
    assert r_p.status_code == 200
    assert r_p.headers["x-trace-id"] == origin_tid

    r_sp = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Obs Room", "created_by": alice, "members": [alice]},
        headers=hdrs,
    )
    assert r_sp.status_code == 200
    space_id = r_sp.json()["space_id"]

    r_t = s.post(
        "/v1/tasks",
        json={"space_id": space_id, "requested_by": alice, "agent_role": "lead"},
        headers=hdrs,
    )
    assert r_t.status_code == 200
    task_id = r_t.json()["task_id"]

    # Verify DB persisted trace_id & traceparent on task and WORM audit_event
    task_row = db.one("select trace_id, traceparent from task where task_id = %s", task_id)
    assert task_row is not None
    assert task_row["trace_id"] == origin_tid
    assert task_row["traceparent"].startswith(f"00-{origin_tid}-")

    audit_rows = db.all(
        "select stream, record_id, trace_id, record from audit_event where trace_id = %s", origin_tid
    )
    assert audit_rows, "audit_event should stamp trace_id from conclave.trace_id GUC"
    assert any(r["record"].get("_trace_id") == origin_tid for r in audit_rows)

    # 3. Broker mints token under origin_tid -> token_mint_log.trace_id matches
    r_tok = b.post("/v1/task-tokens", json={"task_id": task_id, "tool": "store1.search"}, headers=hdrs)
    assert r_tok.status_code == 200
    assert r_tok.headers["x-trace-id"] == origin_tid
    mint_row = db.one("select trace_id, decision from token_mint_log where task_id = %s", task_id)
    assert mint_row is not None
    assert mint_row["trace_id"] == origin_tid
    assert mint_row["decision"] == "allowed"


def test_launch_queue_preserves_originating_trace_across_poll_claim(apps, cf):
    from conclave_db import set_tx_trace_context
    from conclave_telemetry import with_extracted_context
    from session_svc.app import db
    from session_svc.launches import enqueue_run

    s = apps["session"]

    r_def = s.post("/v1/agent-definitions", json={"role": "lead", "version": 1, "tools": ["store1.search"]})
    assert r_def.status_code == 200

    bob = cf.principal("p:obs_bob", "Bob Obs")
    space_id = cf.space(bob, [bob], name="Launch Room")

    origin_tid = "6952be2400112233445566778899aabb"
    origin_tp = f"00-{origin_tid}-fedcba9876543210-01"

    with with_extracted_context({"traceparent": origin_tp}), db.tx() as conn:
        launch_id = enqueue_run(
            conn,
            space_id=space_id,
            requested_by=bob,
            role="lead",
            prompt="check status",
            purpose="test_obs",
            purpose_ref="ref_1",
            result_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
            group_key=f"obs:{space_id}",
        )

    # Simulate agents-api polling under a completely different poll trace ID
    poll_tid = "6952be24ffffffffffffffffffffffff"
    poll_tp = f"00-{poll_tid}-aaaaaaaaaaaaaaaa-01"
    claimed = s.post("/v1/launches/claim", json={"limit": 10}, headers={"traceparent": poll_tp}).json()
    mine = [c for c in claimed if c["launch_id"] == launch_id]
    assert len(mine) == 1
    assert mine[0]["traceparent"] == origin_tp
    assert "tracestate" not in mine[0]

    # Created task must inherit the ORIGINATING trace, NOT the poll trace!
    task_row = db.one("select trace_id, traceparent from task where task_id = %s", mine[0]["task_id"])
    assert task_row["trace_id"] == origin_tid
    assert task_row["traceparent"] == origin_tp

    # Verify set_tx_trace_context genuinely clears GUCs when passed empty strings.
    with db.tx() as conn:
        set_tx_trace_context(conn, trace_id=origin_tid, traceparent=origin_tp)
        assert conn.execute("select current_setting('conclave.trace_id', true) as v").fetchone()["v"] == origin_tid
        set_tx_trace_context(conn, trace_id="", traceparent="")
        assert conn.execute("select current_setting('conclave.trace_id', true) as v").fetchone()["v"] == ""


def test_idle_periodic_job_and_poll_endpoints_emit_zero_spans(apps):
    from session_svc.app import db
    from session_svc.jobs import periodic, run_job

    @periodic("obs-idle-test-job", seconds=60)
    def _noop(conn):
        conn.execute("select 1").fetchone()
        return 0

    provider = trace.get_tracer_provider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    exporter.clear()

    run_job(db, "obs-idle-test-job")
    s = apps["session"]
    assert s.post("/v1/launches/claim", json={"limit": 5}).status_code == 200
    assert s.get("/v1/supervised").status_code == 200
    assert s.post("/v1/approval-wakes/claim").status_code == 200
    assert s.post("/v1/question-wakes/claim").status_code == 200
    assert s.post("/v1/file-text/claim", json={}).status_code == 200
    assert s.post("/v1/reviews/claim", json={"limit": 4}).status_code == 200
    assert exporter.get_finished_spans() == ()


def test_real_postgres_check_violation_never_leaks_row_detail_to_spans_or_logs(apps):
    import json
    import logging

    import psycopg
    from conclave_telemetry import ConclaveJsonFormatter, start_span
    from session_svc.app import db

    provider = trace.get_tracer_provider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    exporter.clear()

    fmt = ConclaveJsonFormatter("session-svc")
    formatted_log = ""
    # Kept out of the statements below: a traceback quotes the lines of code it passes through.
    secret = "PROMPT: acquire Falcon Corp at $42/share"
    with pytest.raises(psycopg.errors.CheckViolation):
        try:
            with db.tx() as conn:
                conn.execute(
                    "create temp table _obs_check_probe "
                    f"(id text, body text check (body <> '{secret}')) on commit drop"
                )
                with start_span("pg.check_probe"):
                    conn.execute(
                        "insert into _obs_check_probe values (%s, %s)",
                        ("m2", secret),
                    )
        except psycopg.errors.CheckViolation as exc:
            rec = logging.getLogger("probe").makeRecord(
                "probe", logging.ERROR, __file__, 1, "insert failed", (), (type(exc), exc, exc.__traceback__)
            )
            formatted_log = fmt.format(rec)
            raise

    spans_dump = json.dumps(
        [
            {
                "name": sp.name,
                "status": sp.status.description,
                "attrs": dict(sp.attributes or {}),
                "events": [{"name": e.name, "attrs": dict(e.attributes or {})} for e in sp.events],
            }
            for sp in exporter.get_finished_spans()
        ]
    )
    assert "Falcon Corp" not in spans_dump
    assert "PROMPT" not in spans_dump
    assert formatted_log
    assert "Falcon Corp" not in formatted_log
    assert "PROMPT" not in formatted_log


@pytest.mark.parametrize("path", ["/healthz", "/readyz"])
def test_health_endpoints_still_return_trace_headers_when_traceparent_supplied(apps, path):
    s = apps["session"]
    tid = "6952be241234567890abcdef12345678"
    r = s.get(path, headers={"traceparent": f"00-{tid}-0102030405060708-01"})
    assert r.status_code == 200
    assert r.headers["x-trace-id"] == tid
