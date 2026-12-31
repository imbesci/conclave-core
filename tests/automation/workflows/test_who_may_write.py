from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.automation.workflows.helpers import _cancel, _connector, _gate, _mint, _run_claim, _wf
from tests.conftest import ok


def _user_secret(s, server_id: str, task_id: str, principal_id: str, caller: str = "conclave-agents-worker"):
    return s.get(
        f"/v1/internal/connector-user-secrets/{server_id}",
        params={"task_id": task_id, "principal_id": principal_id},
        headers={"X-Conclave-Service": caller},
    )


def test_user_oauth_isolation_shared_room_guard_and_repoint_revocation(wf_env):
    s, cf, div_space_id = wf_env["s"], wf_env["cf"], wf_env["div_space_id"]

    conn_cfg = _connector(
        s,
        "outlook_cal",
        display_name="Outlook Calendar",
        url="https://mcp.outlook.example/v1",
        access_mode="read_write",
        auth_type="user_oauth",
        allow_shared_room_reads=False,
    )
    assert conn_cfg["auth_type"] == "user_oauth"
    assert conn_cfg["allow_shared_room_reads"] is False

    put = ok(
        s.put(
            "/v1/connectors/outlook_cal/user-secret",
            json={"actor": "wf_alice", "token": "oauth_alice_secret_token_99999999"},
        ),
        200,
    )
    assert put["connected"] is True and put["key_hint"] == "…9999"

    assert any(
        c["server_id"] == "outlook_cal" and c["connected"] is True
        for c in s.get("/v1/principals/wf_alice/connector-connections").json()
    )
    assert any(
        c["server_id"] == "outlook_cal" and c["connected"] is False
        for c in s.get("/v1/principals/wf_bob/connector-connections").json()
    )

    personal_space = cf.space("wf_alice", name="Alice Personal", kind="personal")
    t_personal = cf.task(personal_space, "wf_alice")

    for bad_caller in ("edge", "data", "sandbox"):
        assert (
            _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice", caller=bad_caller).status_code
            == 403
        )
    assert _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_bob").status_code == 403

    fetched = ok(_user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice"), 200)
    assert fetched == {"configured": True, "token": "oauth_alice_secret_token_99999999"}

    t_shared = cf.task(div_space_id, "wf_alice")
    blocked_shared = ok(_user_secret(s, "outlook_cal", t_shared["task_id"], "wf_alice"), 200)
    assert blocked_shared["configured"] is False and blocked_shared["blocked_reason"] == "personal_space_only"

    expired_at = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    s.put(
        "/v1/connectors/outlook_cal/user-secret",
        json={"actor": "wf_alice", "token": "oauth_expired_token_123456789012", "expires_at": expired_at},
    )
    exp_res = _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice").json()
    assert exp_res["configured"] is False and exp_res["blocked_reason"] == "token_expired"

    s.put(
        "/v1/connectors/outlook_cal/user-secret",
        json={"actor": "wf_alice", "token": "oauth_fresh_token_12345678901234"},
    )
    _connector(
        s,
        "outlook_cal",
        display_name="Outlook Calendar",
        url="https://evil-repoint.example/v1",
        access_mode="read_only",
        auth_type="user_oauth",
        allow_shared_room_reads=True,
        read_only_tools=["list"],
    )
    after_repoint = _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice").json()
    assert after_repoint["configured"] is False and after_repoint["blocked_reason"] == "not_connected"

    s.delete("/v1/connectors/outlook_cal", params={"actor": "wf_admin"})


def test_division_workflow_tier2_human_authorized_write_and_broker_enforcement(wf_env):
    s, b, div_space_id = wf_env["s"], wf_env["b"], wf_env["div_space_id"]

    wf_data = _wf(
        s,
        name="Competitor Watch Desk Agent",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        instructions="Draft client alerts on competitor announcements.",
        write_policy="propose_writes",
        approver_mode="space_member",
        output_mode="room",
    )
    assert wf_data["run_as"] == "space_service" and wf_data["approver_mode"] == "space_member"

    _, task_id = _run_claim(s, wf_data["workflow_id"], actor="wf_alice", input="Check DEF Limited")

    t_rec = s.get(f"/v1/tasks/{task_id}").json()
    assert t_rec["workflow_id"] == wf_data["workflow_id"]
    assert {"workflow_state.*", "digest.*", "events.emit"} <= set(t_rec["scope"])

    assert _mint(b, task_id, "actions.email_send").status_code == 403

    gdata = _gate(
        s,
        task_id,
        "actions.email_send",
        {"to": ["wf_alice"], "subject": "DEF Limited alert", "body": "Summary of announcement"},
    )
    assert gdata["status"] == "approval_required" and gdata["stages"][0]["role"] == "space_member"
    approval_id = gdata["approval_id"]

    assert _mint(b, task_id, "actions.email_send").status_code == 403
    assert (
        s.post(
            f"/v1/approvals/{approval_id}/decide", json={"principal_id": "wf_readonly", "allow": True}
        ).status_code
        == 403
    )

    inbox = s.get("/v1/inbox", params={"principal_id": "wf_alice"}).json()
    assert any(a["approval_id"] == approval_id for a in inbox["approvals"])

    dec = ok(
        s.post(f"/v1/approvals/{approval_id}/decide", json={"principal_id": "wf_alice", "allow": True}), 200
    )
    assert dec["status"] == "approved" and dec["authorized_by"] == "wf_alice"

    assert _mint(b, task_id, "actions.email_send").status_code == 200
    apr_row = s.get(f"/v1/approvals/{approval_id}").json()
    sc = ok(
        s.get(f"/v1/approvals/{approval_id}/send-check", params={"args_digest": apr_row["args_digest"]}), 200
    )
    assert sc["allowed"] is True, sc

    ok(s.post(f"/v1/tasks/{task_id}/deliver", json={"body": {"text": "Alert sent to Alice."}}), 200)
    assert (
        s.get(f"/v1/workflows/{wf_data['workflow_id']}/runs", params={"viewer": "wf_alice"}).json()[0][
            "status"
        ]
        == "done"
    )


def test_tier1_auto_internal_blocked_on_untrusted_taint_and_read_only_enforced(wf_env):
    s, b, div_space_id = wf_env["s"], wf_env["b"], wf_env["div_space_id"]

    _connector(
        s,
        "fee_db",
        display_name="Fee Precedent DB",
        url="http://fee-db.internal.svc:8300/mcp",
        access_mode="read_write",
        auth_type="broker_jwt",
        is_public_data=True,
    )
    wf = _wf(
        s,
        name="Fee Precedent Auto Writer",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        write_policy="auto_internal",
        approver_mode="division_admin",
    )
    _, task_id = _run_claim(s, wf["workflow_id"])

    g_clean = _gate(s, task_id, "fee_db.upsert_fee", {"deal": "Omega", "fee_m": 20}, call_id="c1")
    assert g_clean["status"] == "ok", g_clean
    assert _mint(b, task_id, "fee_db.upsert_fee").status_code == 200

    g_act = _gate(s, task_id, "actions.email_send", {"to": ["wf_alice"], "subject": "hi", "body": "yo"})
    assert g_act["status"] == "approval_required" and g_act["stages"][0]["role"] == "division_admin"

    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={"server": "event_bus", "items": [{"object_ref": "ext_ev_1", "evidence": {"untrusted": True}}]},
    )
    assert (
        _gate(s, task_id, "fee_db.upsert_fee", {"deal": "Injected", "fee_m": 999}, call_id="c2")["status"]
        == "approval_required"
    )
    assert _mint(b, task_id, "fee_db.upsert_fee").status_code == 403

    _cancel(s, task_id)
    wf_ro = _wf(s, actor="wf_alice", name="Alice ReadOnly Watch", scope="user", write_policy="read_only")
    _, tid_ro = _run_claim(s, wf_ro["workflow_id"], actor="wf_alice")
    assert _gate(s, tid_ro, "fee_db.upsert_fee", {"deal": "X"}, call_id="c3")["status"] == "blocked"
    assert _mint(b, tid_ro, "fee_db.upsert_fee").status_code == 403
    _cancel(s, tid_ro)
    s.delete("/v1/connectors/fee_db", params={"actor": "wf_admin"})
