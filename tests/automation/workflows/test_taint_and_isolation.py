from __future__ import annotations

import json

from tests.automation.workflows.helpers import (
    _BUS_EVENT_FIELDS,
    _cancel,
    _connector,
    _gate,
    _ingest,
    _mint,
    _run_claim,
    _wf,
)
from tests.conftest import ok


def test_no_taint_laundering_and_only_the_owner_runs_it(wf_env):
    s, b = wf_env["s"], wf_env["b"]
    div_space_id, priv_space_id = wf_env["div_space_id"], wf_env["priv_space_id"]

    wf_owner = _wf(
        s,
        actor="wf_alice",
        name="Alice Room Assistant",
        scope="space",
        space_id=priv_space_id,
        write_policy="propose_writes",
    )
    assert (
        s.post(
            f"/v1/workflows/{wf_owner['workflow_id']}/run",
            json={"actor": "wf_bob", "input": "Exfiltrate Alice calendar"},
        ).status_code
        == 403
    )

    _connector(
        s,
        "fee_db_h1",
        display_name="Fee DB H1",
        url="http://fee-db-h1.internal.svc:8300/mcp",
        access_mode="read_write",
        auth_type="broker_jwt",
        is_public_data=True,
    )
    wf_auto = _wf(
        s,
        name="Tier1 Auto Writer H1",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        write_policy="auto_internal",
        approver_mode="division_admin",
    )

    r_inp, tid_1 = _run_claim(s, wf_auto["workflow_id"], actor="wf_alice", input="Injected fee=999")
    assert r_inp["untrusted_trigger"] is True
    assert _gate(s, tid_1, "fee_db_h1.write", {"v": 1}, call_id="h1a")["status"] == "approval_required"
    assert _mint(b, tid_1, "fee_db_h1.write").status_code == 403
    ok(
        s.put(
            f"/v1/tasks/{tid_1}/workflow-state/tainted_note", json={"value": {"note": "from untrusted run"}}
        ),
        200,
    )
    _cancel(s, tid_1)

    _, tid_2 = _run_claim(s, wf_auto["workflow_id"])
    assert _mint(b, tid_2, "fee_db_h1.write").status_code == 200
    assert ok(s.get(f"/v1/tasks/{tid_2}/workflow-state/tainted_note"), 200)["found"] is True
    assert s.get(f"/v1/tasks/{tid_2}/label-set").json()["untrusted_data_read"] is True
    assert _gate(s, tid_2, "fee_db_h1.write", {"v": 2}, call_id="h1b")["status"] == "approval_required"
    assert _mint(b, tid_2, "fee_db_h1.write").status_code == 403
    _cancel(s, tid_2)

    _, tid_3 = _run_claim(s, wf_auto["workflow_id"])
    s.post(f"/v1/tasks/{tid_3}/reads", json={"server": "history", "items": [{"object_ref": "msg_1"}]})
    assert _gate(s, tid_3, "fee_db_h1.write", {"v": 3}, call_id="h1c")["status"] == "approval_required"
    assert _mint(b, tid_3, "fee_db_h1.write").status_code == 403
    _cancel(s, tid_3)
    s.delete("/v1/connectors/fee_db_h1", params={"actor": "wf_admin"})


def test_events_and_epochs_stay_isolated(wf_env):
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus

    s, cf, priv_space_id = wf_env["s"], wf_env["cf"], wf_env["priv_space_id"]

    s.post(
        "/v1/event-sources",
        json={
            "actor": "wf_admin",
            "source_id": "div_only_feed",
            "display_name": "IB-only Feed",
            "kind": "webhook",
            "auth_mode": "hmac_sha256",
            "signature_header": "X-Feed-Sig",
            "division_id": "div_wf",
        },
    )
    sec = "div_only_feed_secret_key_2026"
    s.put("/v1/event-sources/div_only_feed/secret", json={"actor": "wf_admin", "secret": sec})

    cf.principal("wf_outsider", "Outsider", raw=True)
    wf_out = _wf(
        s,
        actor="wf_outsider",
        name="Outsider Listener",
        scope="user",
        triggers=[{"kind": "event", "event_pattern": "feed.*"}],
    )

    raw = json.dumps({"event_type": "feed.alert", "id": "fa-1", "secret": "ib-only"}).encode()
    assert _ingest(s, "div_only_feed", raw, header="X-Feed-Sig", secret=sec).status_code == 200
    with cf.tx() as conn:
        dispatch_event_bus(conn)
    assert s.get(f"/v1/workflows/{wf_out['workflow_id']}/runs", params={"viewer": "wf_outsider"}).json() == []
    assert not any(
        e["source_id"] == "div_only_feed"
        for e in s.get("/v1/bus-events", params={"viewer": "wf_outsider"}).json()
    )

    wf_priv = _wf(
        s,
        actor="wf_alice",
        name="Private Epoch Watch",
        scope="space",
        space_id=priv_space_id,
        write_policy="read_only",
    )
    _, tid = _run_claim(s, wf_priv["workflow_id"], actor="wf_alice")
    s.put(f"/v1/tasks/{tid}/workflow-state/epoch1_secret", json={"value": {"deal": "early-epoch"}})
    s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Epoch 1 sensitive summary"}})

    cf.principal("wf_late", "Late Joiner", groups=["grp_wf_ib"], raw=True)
    s.post(f"/v1/spaces/{priv_space_id}/members", json={"principal_id": "wf_late", "added_by": "wf_alice"})

    assert (
        len(s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_alice"}).json()) == 1
    )
    assert (
        len(s.get(f"/v1/workflows/{wf_priv['workflow_id']}/state", params={"viewer": "wf_alice"}).json()) == 1
    )
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_late"}).json() == []
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/state", params={"viewer": "wf_late"}).json() == []

    s.delete(f"/v1/spaces/{priv_space_id}/members/wf_alice", params={"removed_by": "wf_admin"})
    assert s.get(
        f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_alice"}
    ).status_code in (403, 404)
    s.post(f"/v1/spaces/{priv_space_id}/members", json={"principal_id": "wf_alice", "added_by": "wf_admin"})


def test_workflow_limits_and_inputs_are_hardened(wf_env):
    from session_svc.automation.event_bus.dispatching import dispatch_event_bus
    from session_svc.automation.event_bus.matching import _verify_webhook_auth
    from session_svc.automation.events import emitting

    s, b, cf, div_space_id = wf_env["s"], wf_env["b"], wf_env["cf"], wf_env["div_space_id"]

    r_unk = _ingest(s, "does_not_exist_xyz", b"{}")
    assert r_unk.status_code == 401 and r_unk.json()["detail"] == "invalid webhook credentials"

    base_src = {
        "actor": "wf_admin",
        "source_id": "patch_src",
        "kind": "webhook",
        "auth_mode": "hmac_sha256",
        "signature_header": "Stripe-Signature",
    }
    s.post(
        "/v1/event-sources",
        json={
            **base_src,
            "display_name": "Patchable Source",
            "division_id": "div_wf",
            "allowed_spaces": [div_space_id],
            "enabled": True,
        },
    )
    sec = "patch_src_secret_2026_abc"
    s.put("/v1/event-sources/patch_src/secret", json={"actor": "wf_admin", "secret": sec})
    resaved = s.post("/v1/event-sources", json={**base_src, "display_name": "Patchable Source v2"}).json()
    assert (
        resaved["division_id"] == "div_wf"
        and resaved["allowed_spaces"] == [div_space_id]
        and resaved["enabled"] is True
    )

    assert (
        _verify_webhook_auth(
            {"auth_mode": "hmac_sha256", "signature_header": "Stripe-Signature", "timestamp_header": ""},
            sec,
            b'{"event_type":"test.ping"}',
            {"Stripe-Signature": "sha256=ééé"},
            via_edge=False,
        )
        is False
    )

    spoof_body = json.dumps({"event_type": "approval.decided", "space_id": div_space_id}).encode()
    first = ok(
        _ingest(
            s,
            "patch_src",
            spoof_body,
            header="Stripe-Signature",
            secret=sec,
            extra={"X-Idempotency-Key": "attacker-1"},
        ),
        200,
    )
    assert first["event_type"] == "ext.patch_src.approval.decided" and first["duplicate"] is False
    replay = ok(
        _ingest(
            s,
            "patch_src",
            spoof_body,
            header="Stripe-Signature",
            secret=sec,
            extra={"X-Idempotency-Key": "attacker-2"},
        ),
        200,
    )
    assert replay["duplicate"] is True

    with cf.tx() as conn:
        sys_ev = emitting.emit(
            conn,
            "file.uploaded",
            space_id=div_space_id,
            actor="system",
            ref_id="deck.pdf",
            payload={"name": "deck.pdf"},
        )
    with cf.tx() as conn:
        dispatch_event_bus(conn)
    listed = ok(
        s.get(
            "/v1/bus-events", params={"viewer": "wf_admin", "event_type": "room.file_uploaded", "limit": 100}
        )
    )
    shown = next(e for e in listed if e["idempotency_key"] == f"dom:{sys_ev}")
    assert (shown["source_id"], shown["principal_id"], shown["subject_ref"], shown["dispatched"]) == (
        "internal",
        None,
        "deck.pdf",
        True,
    )
    assert shown["payload"] == {"ref_id": "deck.pdf", "actor": "system", "epoch": None, "name": "deck.pdf"}
    assert (shown["trust_level"], shown["chain_depth"], shown["causation_id"]) == ("internal_verified", 0, "")
    assert set(shown) == _BUS_EVENT_FIELDS and all(set(e) == _BUS_EVENT_FIELDS for e in listed)

    cf.role("wf_admin", "compliance_admin")
    pol = ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "wf_admin",
                "name": "Compliance Gate M6",
                "tool_pattern": "actions.email_send",
                "owner_tier": "compliance",
                "stages": [{"role": "compliance"}],
                "enabled": True,
            },
        ),
        200,
    )
    wf_m = _wf(
        s,
        name="M1/M5/M6 Workflow",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        write_policy="propose_writes",
        approver_mode="space_member",
    )
    _, tid_m = _run_claim(s, wf_m["workflow_id"])
    g_m = _gate(s, tid_m, "actions.email_send", {"to": ["wf_alice"], "subject": "M6", "body": "ok"})
    assert g_m["status"] == "approval_required"
    assert g_m["stages"][0]["role"] == "space_member" and any(
        st["role"] == "compliance" for st in g_m["stages"]
    )
    apr_id = g_m["approval_id"]

    s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": "wf_admin"})

    s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "wf_alice", "allow": True})
    assert (
        ok(s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "wf_admin", "allow": True}), 200)[
            "status"
        ]
        == "approved"
    )

    assert _mint(b, tid_m, "actions.email_send", approval_id="apr_wrong_id").status_code == 403
    assert _mint(b, tid_m, "actions.email_send", approval_id=apr_id).status_code == 200
    _cancel(s, tid_m)

    run_q = s.post(f"/v1/workflows/{wf_m['workflow_id']}/run", json={"actor": "wf_admin"}).json()
    assert run_q["status"] == "queued"
    s.patch(f"/v1/workflows/{wf_m['workflow_id']}", json={"actor": "wf_admin", "enabled": False})
    runs_after = s.get(f"/v1/workflows/{wf_m['workflow_id']}/runs", params={"viewer": "wf_admin"}).json()
    assert next(r for r in runs_after if r["run_id"] == run_q["run_id"])["status"] == "cancelled"

    _connector(
        s,
        "personal_mail_m9",
        display_name="Personal Mail",
        url="https://mail-m9.example/mcp",
        access_mode="read_only",
        auth_type="user_oauth",
        allow_shared_room_reads=True,
        read_only_tools=["read"],
    )
    t_m9 = cf.task(wf_env["priv_space_id"], "wf_alice")
    ok(
        s.post(
            f"/v1/tasks/{t_m9['task_id']}/reads",
            json={"server": "personal_mail_m9", "items": [{"object_ref": "inbox_1"}]},
        ),
        200,
    )
    assert (
        s.post(
            f"/v1/tasks/{t_m9['task_id']}/digest",
            json={
                "title": "Private Email Summary",
                "summary": "Should not leak to room digest",
                "relevance_score": 90,
            },
        ).status_code
        == 403
    )
    _cancel(s, t_m9["task_id"])
    s.delete("/v1/connectors/personal_mail_m9", params={"actor": "wf_admin"})
    s.delete("/v1/event-sources/patch_src", params={"actor": "wf_admin"})
