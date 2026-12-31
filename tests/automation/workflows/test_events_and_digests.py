from __future__ import annotations

import json

from tests.automation.workflows.helpers import _cancel, _ingest, _run_claim, _wf
from tests.conftest import ok


def test_event_bus_webhook_hmac_dedup_scope_debounce_and_chain_cap(wf_env):
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus

    s, cf = wf_env["s"], wf_env["cf"]
    div_space_id, priv_space_id = wf_env["div_space_id"], wf_env["priv_space_id"]

    assert (
        s.post(
            "/v1/event-sources",
            json={
                "actor": "wf_admin",
                "source_id": "bad_open_hook",
                "display_name": "Open Hook",
                "kind": "webhook",
                "auth_mode": "none",
            },
        ).status_code
        == 400
    )

    ok(
        s.post(
            "/v1/event-sources",
            json={
                "actor": "wf_admin",
                "source_id": "docusign_deals",
                "display_name": "DocuSign Webhooks",
                "kind": "webhook",
                "auth_mode": "hmac_sha256",
                "signature_header": "X-DocuSign-Sig",
                "mapping": {
                    "event_type_path": "meta.kind",
                    "subject_path": "envelope.deal_name",
                    "space_id_path": "envelope.room_id",
                    "idempotency_path": "envelope.event_uuid",
                },
                "division_id": "div_wf",
                "allowed_spaces": [div_space_id],
            },
        ),
        200,
    )
    secret = "whsec_super_secret_docusign_key_2026"
    s.put("/v1/event-sources/docusign_deals/secret", json={"actor": "wf_admin", "secret": secret})

    wf = _wf(
        s,
        name="Engagement Letter Fee Logger",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        write_policy="propose_writes",
        approver_mode="division_admin",
        triggers=[
            {
                "kind": "event",
                "event_pattern": "engagement_letter.*",
                "source_filter": "docusign_deals",
                "match_rules": {"payload.envelope.status": "signed"},
            }
        ],
    )

    payload_bytes = json.dumps(
        {
            "meta": {"kind": "engagement_letter.signed"},
            "envelope": {
                "deal_name": "Project Titan",
                "room_id": div_space_id,
                "event_uuid": "evt-titan-001",
                "status": "signed",
            },
        }
    ).encode("utf-8")

    assert _ingest(s, "docusign_deals", payload_bytes, sig="sha256=deadbeef").status_code == 401
    bad_scope_bytes = json.dumps(
        {
            "meta": {"kind": "engagement_letter.signed"},
            "envelope": {
                "deal_name": "Secret",
                "room_id": priv_space_id,
                "event_uuid": "evt-bad-1",
                "status": "signed",
            },
        }
    ).encode("utf-8")
    assert _ingest(s, "docusign_deals", bad_scope_bytes, secret=secret).status_code == 403

    ing1 = ok(_ingest(s, "docusign_deals", payload_bytes, secret=secret), 200)
    assert ing1["duplicate"] is False and ing1["event_type"] == "engagement_letter.signed"
    assert ok(_ingest(s, "docusign_deals", payload_bytes, secret=secret), 200)["duplicate"] is True

    with cf.tx() as conn:
        assert dispatch_event_bus(conn) >= 1

    runs = s.get(f"/v1/workflows/{wf['workflow_id']}/runs", params={"viewer": "wf_admin"}).json()
    assert len(runs) == 1 and runs[0]["untrusted_trigger"] is True

    claimed = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid = next(c["task_id"] for c in claimed if c["launch_id"] == runs[0]["launch_id"])
    assert s.get(f"/v1/tasks/{tid}/label-set").json()["untrusted_data_read"] is True

    cf.sql("update workflow_run set chain_depth = 3 where run_id = %s", runs[0]["run_id"])
    assert (
        s.post(
            "/v1/bus-events/emit", json={"task_id": tid, "event_type": "loop.test", "payload": {}}
        ).status_code
        == 409
    )
    _cancel(s, tid)


def test_workflow_state_ifc_labels_and_daily_digest_sensitivity_and_per_user_dismissal(wf_env):
    s, div_space_id = wf_env["s"], wf_env["div_space_id"]

    wf = _wf(
        s,
        name="Daily Sector Digest",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        output_mode="digest",
        write_policy="read_only",
    )
    _, tid = _run_claim(s, wf["workflow_id"])

    ok(s.put(f"/v1/tasks/{tid}/workflow-state/last_cursor", json={"value": {"seen_ids": ["a1", "a2"]}}), 200)
    got_st = s.get(f"/v1/tasks/{tid}/workflow-state/last_cursor").json()
    assert got_st["found"] is True and got_st["value"] == {"seen_ids": ["a1", "a2"]}

    item_high_id = ok(
        s.post(
            f"/v1/tasks/{tid}/digest",
            json={
                "title": "Peer Bank Acquires Fintech Rival for $1.2B",
                "summary": "Major consolidation impacting mid-market multiples.",
                "source_name": "FT",
                "source_url": "https://ft.example/articles/1",
                "relevance_score": 85,
                "tags": ["m&a", "fintech"],
                "suggested_action": "Draft client outreach note",
                "suggested_prompt": "Draft a concise client note on the $1.2B fintech acquisition.",
                "dedupe_key": "ft-1",
            },
        ),
        200,
    )["item_id"]
    ok(
        s.post(
            f"/v1/tasks/{tid}/digest",
            json={
                "title": "Minor Regional Office Opening",
                "summary": "Routine local expansion.",
                "source_name": "Wire",
                "relevance_score": 30,
                "tags": ["general"],
                "dedupe_key": "wire-2",
            },
        ),
        200,
    )

    dlv = ok(s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Published 2 digest items."}}), 200)
    assert dlv["delivered_to"] == "digest" and dlv["message_id"] is None

    feed_a = s.get("/v1/digest", params={"viewer": "wf_alice"}).json()
    assert any(i["item_id"] == item_high_id for i in feed_a["items"])
    assert not any(i["relevance_score"] == 30 for i in feed_a["items"])
    assert feed_a["suppressed_count"] >= 1
    assert any(
        i["relevance_score"] == 30
        for i in s.get("/v1/digest", params={"viewer": "wf_alice", "min_score": 20}).json()["items"]
    )

    ok(s.patch(f"/v1/digest/{item_high_id}", json={"actor": "wf_alice", "status": "dismissed"}), 200)
    assert not any(
        i["item_id"] == item_high_id
        for i in s.get("/v1/digest", params={"viewer": "wf_alice"}).json()["items"]
    )
    assert any(
        i["item_id"] == item_high_id for i in s.get("/v1/digest", params={"viewer": "wf_bob"}).json()["items"]
    )

    tpl = _wf(
        s,
        name="Keep Warm Template",
        scope="template",
        instructions="Check meetings older than 8 weeks and propose calendar holds.",
        write_policy="propose_writes",
        triggers=[{"kind": "cron", "cron_expr": "0 8 * * 1-5", "timezone": "America/New_York"}],
    )
    inst = ok(
        s.post(
            f"/v1/workflows/{tpl['workflow_id']}/instantiate", json={"actor": "wf_alice", "scope": "user"}
        ),
        200,
    )
    assert inst["scope"] == "user" and inst["owner_principal_id"] == "wf_alice"
    assert len(inst["triggers"]) == 1 and inst["triggers"][0]["next_run_at"] is not None
    assert not any(
        w["workflow_id"] == inst["workflow_id"]
        for w in s.get("/v1/workflows", params={"viewer": "wf_bob"}).json()
    )
