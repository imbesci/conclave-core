"""Integration & security tests for Autonomous Workflow Agents, Adaptable Event Bus,
Per-User OAuth Connectors, Human-Authorized Division/Service Writes, and Daily Digest."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import pytest


@pytest.fixture()
def wf_env(apps):
    s = apps["session"]
    p = apps["policy"]
    b = apps["broker"]
    from session_svc.app import db

    s.post("/v1/groups", json={"group_id": "grp_wf_ib", "display_name": "IB Workflow Group"})
    s.post("/v1/groups", json={"group_id": "grp_wf_secret", "display_name": "Restricted Secret Group"})

    # Ensure baseline `lead` definition exists without overriding higher versions from other tests.
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "lead",
            "version": 0,
            "tools": [
                "store1.*",
                "docs.*",
                "crm.*",
                "actions.*",
                "sandbox.*",
                "artifacts.*",
                "memory.*",
                "history.*",
                "room_files.*",
                "skills.*",
            ],
            "description": "Lead agent",
        },
    )

    for pid, name, can_act in (
        ("wf_admin", "Workflow Admin", True),
        ("wf_alice", "Alice Banker", True),
        ("wf_bob", "Bob Analyst", True),
        ("wf_readonly", "ReadOnly User", False),
    ):
        s.post(
            "/v1/principals",
            json={
                "principal_id": pid,
                "display_name": name,
                "groups": ["grp_wf_ib"],
                "can_act": can_act,
            },
        )
    s.post("/v1/roles", json={"principal_id": "wf_admin", "role": "platform_admin", "scope_id": "*", "granted_by": "system"})
    s.post(
        "/v1/divisions",
        json={
            "actor": "wf_admin",
            "division_id": "div_wf",
            "display_name": "IB Workflow Division",
            "group_ids": ["grp_wf_ib"],
        },
    )
    s.post(
        "/v1/roles",
        json={"principal_id": "wf_admin", "role": "division_admin", "scope_id": "div_wf", "granted_by": "system"},
    )

    div_resp = s.post(
        "/v1/divisions/div_wf/spaces",
        json={"actor": "wf_admin", "name": "IB Desk Room", "admission": [["grp_wf_ib"]]},
    )
    assert div_resp.status_code == 200, div_resp.text
    div_space = div_resp.json()
    div_space_id = div_space["space_id"]
    for member in ("wf_admin", "wf_alice", "wf_bob", "wf_readonly"):
        s.post(f"/v1/spaces/{div_space_id}/members", json={"principal_id": member, "added_by": "wf_admin"})

    priv_space = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Deal Alpha Private", "created_by": "wf_alice"},
    ).json()["space_id"]
    s.post(f"/v1/spaces/{priv_space}/members", json={"principal_id": "wf_bob", "added_by": "wf_alice"})

    yield {
        "s": s,
        "p": p,
        "b": b,
        "db": db,
        "div_space_id": div_space_id,
        "priv_space_id": priv_space,
    }

    # Clean up queued/running launches & triggers so other test files in the shared DB stay clean.
    with db.tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where purpose = 'workflow' and status in ('queued', 'claimed', 'started')")
        conn.execute("update workflow_trigger set enabled = false")
        conn.execute("delete from workflow_trigger_batch")


def test_user_oauth_isolation_shared_room_guard_and_repoint_revocation(wf_env):
    s = wf_env["s"]
    div_space_id = wf_env["div_space_id"]

    # Register a user_oauth connector with allow_shared_room_reads=False (default)
    r = s.post(
        "/v1/connectors",
        json={
            "actor": "wf_admin",
            "server_id": "outlook_cal",
            "display_name": "Outlook Calendar",
            "url": "https://mcp.outlook.example/v1",
            "access_mode": "read_write",
            "auth_type": "user_oauth",
            "allow_shared_room_reads": False,
            "enabled": True,
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["auth_type"] == "user_oauth"
    assert r.json()["allow_shared_room_reads"] is False

    # Alice connects her personal token; Bob does not
    put = s.put(
        "/v1/connectors/outlook_cal/user-secret",
        json={"actor": "wf_alice", "token": "oauth_alice_secret_token_99999999"},
    )
    assert put.status_code == 200, put.text
    assert put.json()["connected"] is True
    assert put.json()["key_hint"] == "…9999"

    conns_a = s.get("/v1/principals/wf_alice/connector-connections").json()
    assert any(c["server_id"] == "outlook_cal" and c["connected"] is True for c in conns_a)
    conns_b = s.get("/v1/principals/wf_bob/connector-connections").json()
    assert any(c["server_id"] == "outlook_cal" and c["connected"] is False for c in conns_b)

    # Personal space task owned by Alice -> internal agents-worker fetch succeeds
    personal_space = s.post("/v1/spaces", json={"kind": "personal", "name": "Alice Personal", "created_by": "wf_alice"}).json()["space_id"]
    t_personal = s.post(
        "/v1/tasks",
        json={"space_id": personal_space, "requested_by": "wf_alice", "agent_role": "lead"},
    ).json()

    # Edge/data/sandbox callers MUST be denied
    for bad_caller in ("edge", "data", "sandbox"):
        deny = s.get(
            "/v1/internal/connector-user-secrets/outlook_cal",
            params={"task_id": t_personal["task_id"], "principal_id": "wf_alice"},
            headers={"X-Conclave-Service": bad_caller},
        )
        assert deny.status_code == 403

    # Principal mismatch MUST be denied (cannot fetch Alice's token using Bob's principal_id)
    mismatch = s.get(
        "/v1/internal/connector-user-secrets/outlook_cal",
        params={"task_id": t_personal["task_id"], "principal_id": "wf_bob"},
        headers={"X-Conclave-Service": "conclave-agents-worker"},
    )
    assert mismatch.status_code == 403

    # Valid personal fetch succeeds
    ok = s.get(
        "/v1/internal/connector-user-secrets/outlook_cal",
        params={"task_id": t_personal["task_id"], "principal_id": "wf_alice"},
        headers={"X-Conclave-Service": "conclave-agents-worker"},
    )
    assert ok.status_code == 200
    assert ok.json() == {"configured": True, "token": "oauth_alice_secret_token_99999999"}

    # Shared room guard: Alice's task in division room is BLOCKED while allow_shared_room_reads=False
    t_shared = s.post(
        "/v1/tasks",
        json={"space_id": div_space_id, "requested_by": "wf_alice", "agent_role": "lead"},
    ).json()
    blocked_shared = s.get(
        "/v1/internal/connector-user-secrets/outlook_cal",
        params={"task_id": t_shared["task_id"], "principal_id": "wf_alice"},
        headers={"X-Conclave-Service": "conclave-agents-worker"},
    )
    assert blocked_shared.status_code == 200
    assert blocked_shared.json()["configured"] is False
    assert blocked_shared.json()["blocked_reason"] == "personal_space_only"

    # Expired token is rejected
    expired_at = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    s.put(
        "/v1/connectors/outlook_cal/user-secret",
        json={"actor": "wf_alice", "token": "oauth_expired_token_123456789012", "expires_at": expired_at},
    )
    exp_res = s.get(
        "/v1/internal/connector-user-secrets/outlook_cal",
        params={"task_id": t_personal["task_id"], "principal_id": "wf_alice"},
        headers={"X-Conclave-Service": "conclave-agents-worker"},
    )
    assert exp_res.json()["configured"] is False
    assert exp_res.json()["blocked_reason"] == "token_expired"

    # Restore valid token then repoint connector URL origin -> ALL user secrets must be revoked (F5 parity)
    s.put(
        "/v1/connectors/outlook_cal/user-secret",
        json={"actor": "wf_alice", "token": "oauth_fresh_token_12345678901234"},
    )
    s.post(
        "/v1/connectors",
        json={
            "actor": "wf_admin",
            "server_id": "outlook_cal",
            "display_name": "Outlook Calendar",
            "url": "https://evil-repoint.example/v1",
            "access_mode": "read_write",
            "auth_type": "user_oauth",
            "allow_shared_room_reads": True,
            "enabled": True,
        },
    )
    after_repoint = s.get(
        "/v1/internal/connector-user-secrets/outlook_cal",
        params={"task_id": t_personal["task_id"], "principal_id": "wf_alice"},
        headers={"X-Conclave-Service": "conclave-agents-worker"},
    )
    assert after_repoint.json()["configured"] is False
    assert after_repoint.json()["blocked_reason"] == "not_connected"

    s.delete("/v1/connectors/outlook_cal", params={"actor": "wf_admin"})


def test_division_workflow_tier2_human_authorized_write_and_broker_enforcement(wf_env):
    s = wf_env["s"]
    b = wf_env["b"]
    div_space_id = wf_env["div_space_id"]

    # Create a division read/write workflow (`propose_writes`, `space_member` approver mode)
    wf = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "Competitor Watch Desk Agent",
            "scope": "division",
            "division_id": "div_wf",
            "space_id": div_space_id,
            "instructions": "Draft client alerts on competitor announcements.",
            "write_policy": "propose_writes",
            "approver_mode": "space_member",
            "output_mode": "room",
        },
    )
    assert wf.status_code == 200, wf.text
    wf_data = wf.json()
    assert wf_data["run_as"] == "space_service"
    assert wf_data["approver_mode"] == "space_member"

    # Trigger manual run and claim it via launcher
    run = s.post(f"/v1/workflows/{wf_data['workflow_id']}/run", json={"actor": "wf_alice", "input": "Check DEF Limited"})
    assert run.status_code == 200, run.text
    claimed = s.post("/v1/launches/claim", json={"limit": 10}).json()
    mine = [c for c in claimed if c["launch_id"] == run.json()["launch_id"]]
    assert len(mine) == 1
    task_id = mine[0]["task_id"]

    # Task record includes workflow metadata & workflow tools in scope
    t_rec = s.get(f"/v1/tasks/{task_id}").json()
    assert t_rec["workflow_id"] == wf_data["workflow_id"]
    assert "workflow_state.*" in t_rec["scope"]
    assert "digest.*" in t_rec["scope"]
    assert "events.emit" in t_rec["scope"]

    # Before approval, broker MUST REFUSE to mint actions.email_send for svc:space:...
    pre_mint = b.post("/v1/task-tokens", json={"task_id": task_id, "tool": "actions.email_send"})
    assert pre_mint.status_code == 403

    # Tool approval gate parks an approval with human stage `space_member` (NEVER `requester`)
    gate = s.post(
        "/v1/tasks/check-tool-approval",
        json={
            "task_id": task_id,
            "tool": "actions.email_send",
            "args": {"to": ["wf_alice"], "subject": "DEF Limited alert", "body": "Summary of announcement"},
        },
    )
    assert gate.status_code == 200, gate.text
    gdata = gate.json()
    assert gdata["status"] == "approval_required"
    assert gdata["stages"][0]["role"] == "space_member"
    approval_id = gdata["approval_id"]

    # Still pending -> broker MUST STILL REFUSE to mint
    assert b.post("/v1/task-tokens", json={"task_id": task_id, "tool": "actions.email_send"}).status_code == 403

    # A member with can_act=False is REFUSED from approving a service write
    ro_decide = s.post(f"/v1/approvals/{approval_id}/decide", json={"principal_id": "wf_readonly", "allow": True})
    assert ro_decide.status_code == 403

    # Alice (space_member with can_act=True) sees it in her Inbox and approves it
    inbox = s.get("/v1/inbox", params={"principal_id": "wf_alice"}).json()
    assert any(a["approval_id"] == approval_id for a in inbox["approvals"])

    dec = s.post(f"/v1/approvals/{approval_id}/decide", json={"principal_id": "wf_alice", "allow": True})
    assert dec.status_code == 200, dec.text
    assert dec.json()["status"] == "approved"
    assert dec.json()["authorized_by"] == "wf_alice"

    # Now broker MINTS the write token because active human Alice authorized it!
    post_mint = b.post("/v1/task-tokens", json={"task_id": task_id, "tool": "actions.email_send"})
    assert post_mint.status_code == 200, post_mint.text

    # Send-check (relay final gate) also passes with service approver + human authorized_by!
    apr_row = s.get(f"/v1/approvals/{approval_id}").json()
    sc = s.get(
        f"/v1/approvals/{approval_id}/send-check",
        params={"args_digest": apr_row["args_digest"]},
    )
    assert sc.status_code == 200
    assert sc.json()["allowed"] is True, sc.json()

    # Deliver workflow answer -> finalizes workflow_run as 'done' and emits workflow.completed
    dlv = s.post(f"/v1/tasks/{task_id}/deliver", json={"body": {"text": "Alert sent to Alice."}})
    assert dlv.status_code == 200, dlv.text
    runs = s.get(f"/v1/workflows/{wf_data['workflow_id']}/runs", params={"viewer": "wf_alice"}).json()
    assert runs[0]["status"] == "done"


def test_tier1_auto_internal_blocked_on_untrusted_taint_and_read_only_enforced(wf_env):
    s = wf_env["s"]
    b = wf_env["b"]
    div_space_id = wf_env["div_space_id"]

    # Register an internal broker_jwt read_write connector
    s.post(
        "/v1/connectors",
        json={
            "actor": "wf_admin",
            "server_id": "fee_db",
            "display_name": "Fee Precedent DB",
            "url": "http://fee-db.internal.svc:8300/mcp",
            "access_mode": "read_write",
            "auth_type": "broker_jwt",
            "enabled": True,
        },
    )

    # Division workflow with write_policy='auto_internal'
    wf = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "Fee Precedent Auto Writer",
            "scope": "division",
            "division_id": "div_wf",
            "space_id": div_space_id,
            "write_policy": "auto_internal",
            "approver_mode": "division_admin",
        },
    ).json()

    run = s.post(f"/v1/workflows/{wf['workflow_id']}/run", json={"actor": "wf_admin"}).json()
    claimed = s.post("/v1/launches/claim", json={"limit": 10}).json()
    task_id = next(c["task_id"] for c in claimed if c["launch_id"] == run["launch_id"])

    # Clean task (zero untrusted reads) -> Tier 1 auto_internal allows broker_jwt write WITHOUT approval
    g_clean = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": task_id, "tool": "fee_db.upsert_fee", "args": {"deal": "Omega", "fee_m": 20}, "call_id": "c1"},
    ).json()
    assert g_clean["status"] == "ok", g_clean
    assert b.post("/v1/task-tokens", json={"task_id": task_id, "tool": "fee_db.upsert_fee"}).status_code == 200

    # actions.* NEVER auto-runs even on clean auto_internal!
    g_act = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": task_id, "tool": "actions.email_send", "args": {"to": ["wf_alice"], "subject": "hi", "body": "yo"}},
    ).json()
    assert g_act["status"] == "approval_required"
    assert g_act["stages"][0]["role"] == "division_admin"

    # Now taint the task with an untrusted read -> Tier 1 auto_internal MUST drop back to human approval & broker MUST deny!
    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={"server": "event_bus", "items": [{"object_ref": "ext_ev_1", "evidence": {"untrusted": True}}]},
    )
    g_tainted = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": task_id, "tool": "fee_db.upsert_fee", "args": {"deal": "Injected", "fee_m": 999}, "call_id": "c2"},
    ).json()
    assert g_tainted["status"] == "approval_required"
    assert b.post("/v1/task-tokens", json={"task_id": task_id, "tool": "fee_db.upsert_fee"}).status_code == 403

    # End task cleanly and verify read_only blocks writes even for human owner
    s.post(f"/v1/tasks/{task_id}/status", json={"status": "cancelled"})
    wf_ro = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_alice",
            "name": "Alice ReadOnly Watch",
            "scope": "user",
            "write_policy": "read_only",
        },
    ).json()
    run_ro = s.post(f"/v1/workflows/{wf_ro['workflow_id']}/run", json={"actor": "wf_alice"}).json()
    claimed_ro = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid_ro = next(c["task_id"] for c in claimed_ro if c["launch_id"] == run_ro["launch_id"])
    g_ro = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": tid_ro, "tool": "fee_db.upsert_fee", "args": {"deal": "X"}, "call_id": "c3"},
    ).json()
    assert g_ro["status"] == "blocked"
    assert b.post("/v1/task-tokens", json={"task_id": tid_ro, "tool": "fee_db.upsert_fee"}).status_code == 403
    s.post(f"/v1/tasks/{tid_ro}/status", json={"status": "cancelled"})
    s.delete("/v1/connectors/fee_db", params={"actor": "wf_admin"})


def test_event_bus_webhook_hmac_dedup_scope_debounce_and_chain_cap(wf_env):
    s = wf_env["s"]
    db = wf_env["db"]
    div_space_id = wf_env["div_space_id"]
    priv_space_id = wf_env["priv_space_id"]
    from session_svc.event_bus import dispatch_event_bus

    # Unauthenticated external webhooks MUST be rejected
    bad_src = s.post(
        "/v1/event-sources",
        json={
            "actor": "wf_admin",
            "source_id": "bad_open_hook",
            "display_name": "Open Hook",
            "kind": "webhook",
            "auth_mode": "none",
        },
    )
    assert bad_src.status_code == 400

    # Create authenticated HMAC webhook source scoped strictly to div_space_id with custom dot-path mapping
    src = s.post(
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
    )
    assert src.status_code == 200, src.text
    secret = "whsec_super_secret_docusign_key_2026"
    s.put("/v1/event-sources/docusign_deals/secret", json={"actor": "wf_admin", "secret": secret})

    # Attach event-triggered workflow with match_rules + 0s debounce
    wf = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "Engagement Letter Fee Logger",
            "scope": "division",
            "division_id": "div_wf",
            "space_id": div_space_id,
            "write_policy": "propose_writes",
            "approver_mode": "division_admin",
            "triggers": [
                {
                    "kind": "event",
                    "event_pattern": "engagement_letter.*",
                    "source_filter": "docusign_deals",
                    "match_rules": {"payload.envelope.status": "signed"},
                }
            ],
        },
    ).json()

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

    # Bad signature -> 401
    bad_sig = s.post(
        "/v1/events/ingest/docusign_deals",
        content=payload_bytes,
        headers={"Content-Type": "application/json", "X-DocuSign-Sig": "sha256=deadbeef"},
    )
    assert bad_sig.status_code == 401

    # Scope containment: valid signature targeting priv_space_id (outside allowed_spaces) -> 403
    bad_scope_bytes = json.dumps(
        {
            "meta": {"kind": "engagement_letter.signed"},
            "envelope": {"deal_name": "Secret", "room_id": priv_space_id, "event_uuid": "evt-bad-1", "status": "signed"},
        }
    ).encode("utf-8")
    bad_scope_sig = "sha256=" + hmac.new(secret.encode(), bad_scope_bytes, hashlib.sha256).hexdigest()
    assert (
        s.post(
            "/v1/events/ingest/docusign_deals",
            content=bad_scope_bytes,
            headers={"Content-Type": "application/json", "X-DocuSign-Sig": bad_scope_sig},
        ).status_code
        == 403
    )

    # Valid signature -> accepted; second send with same idempotency key -> deduplicated
    good_sig = "sha256=" + hmac.new(secret.encode(), payload_bytes, hashlib.sha256).hexdigest()
    ing1 = s.post(
        "/v1/events/ingest/docusign_deals",
        content=payload_bytes,
        headers={"Content-Type": "application/json", "X-DocuSign-Sig": good_sig},
    )
    assert ing1.status_code == 200, ing1.text
    assert ing1.json()["duplicate"] is False
    assert ing1.json()["event_type"] == "engagement_letter.signed"

    ing2 = s.post(
        "/v1/events/ingest/docusign_deals",
        content=payload_bytes,
        headers={"Content-Type": "application/json", "X-DocuSign-Sig": good_sig},
    )
    assert ing2.status_code == 200
    assert ing2.json()["duplicate"] is True

    # Dispatch event bus -> launches 1 untrusted workflow run!
    with db.tx() as conn:
        launched = dispatch_event_bus(conn)
    assert launched >= 1

    runs = s.get(f"/v1/workflows/{wf['workflow_id']}/runs", params={"viewer": "wf_admin"}).json()
    assert len(runs) == 1
    assert runs[0]["untrusted_trigger"] is True

    # Claiming the launch atomically writes untrusted read_log taint before agent turns begin!
    claimed = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid = next(c["task_id"] for c in claimed if c["launch_id"] == runs[0]["launch_id"])
    ls = s.get(f"/v1/tasks/{tid}/label-set").json()
    assert ls["untrusted_data_read"] is True

    # Anti-loop depth cap: emitting from depth 3 fails with 409
    with db.tx() as conn:
        conn.execute("update workflow_run set chain_depth = 3 where run_id = %s", (runs[0]["run_id"],))
    loop_res = s.post("/v1/bus-events/emit", json={"task_id": tid, "event_type": "loop.test", "payload": {}})
    assert loop_res.status_code == 409

    s.post(f"/v1/tasks/{tid}/status", json={"status": "cancelled"})


def test_workflow_state_ifc_labels_and_daily_digest_sensitivity_and_per_user_dismissal(wf_env):
    s = wf_env["s"]
    db = wf_env["db"]
    div_space_id = wf_env["div_space_id"]

    # Create a Digest workflow in the division room
    wf = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "Daily Sector Digest",
            "scope": "division",
            "division_id": "div_wf",
            "space_id": div_space_id,
            "output_mode": "digest",
            "write_policy": "read_only",
        },
    ).json()
    run = s.post(f"/v1/workflows/{wf['workflow_id']}/run", json={"actor": "wf_admin"}).json()
    claimed = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid = next(c["task_id"] for c in claimed if c["launch_id"] == run["launch_id"])

    # Persistent workflow_state round-trip
    put_st = s.put(f"/v1/tasks/{tid}/workflow-state/last_cursor", json={"value": {"seen_ids": ["a1", "a2"]}})
    assert put_st.status_code == 200, put_st.text
    got_st = s.get(f"/v1/tasks/{tid}/workflow-state/last_cursor").json()
    assert got_st["found"] is True
    assert got_st["value"] == {"seen_ids": ["a1", "a2"]}

    # Publish two digest items: high relevance (85) and low relevance (30)
    d1 = s.post(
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
    )
    assert d1.status_code == 200, d1.text
    item_high_id = d1.json()["item_id"]

    d2 = s.post(
        f"/v1/tasks/{tid}/digest",
        json={
            "title": "Minor Regional Office Opening",
            "summary": "Routine local expansion.",
            "source_name": "Wire",
            "relevance_score": 30,
            "tags": ["general"],
            "dedupe_key": "wire-2",
        },
    )
    assert d2.status_code == 200

    # Quiet digest delivery marks run done without posting a chat message to the room
    dlv = s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Published 2 digest items."}})
    assert dlv.status_code == 200
    assert dlv.json()["delivered_to"] == "digest"
    assert dlv.json()["message_id"] is None

    # Default sensitivity (50): shows 85, suppresses 30
    feed_a = s.get("/v1/digest", params={"viewer": "wf_alice"}).json()
    assert any(i["item_id"] == item_high_id for i in feed_a["items"])
    assert not any(i["relevance_score"] == 30 for i in feed_a["items"])
    assert feed_a["suppressed_count"] >= 1

    # Dial sensitivity down to 20 -> now 30 appears too!
    feed_low = s.get("/v1/digest", params={"viewer": "wf_alice", "min_score": 20}).json()
    assert any(i["relevance_score"] == 30 for i in feed_low["items"])

    # Alice dismisses item_high_id -> hidden for Alice, STILL active for Bob!
    dis = s.patch(f"/v1/digest/{item_high_id}", json={"actor": "wf_alice", "status": "dismissed"})
    assert dis.status_code == 200
    feed_a2 = s.get("/v1/digest", params={"viewer": "wf_alice"}).json()
    assert not any(i["item_id"] == item_high_id for i in feed_a2["items"])
    feed_b = s.get("/v1/digest", params={"viewer": "wf_bob"}).json()
    assert any(i["item_id"] == item_high_id for i in feed_b["items"])

    # Template instantiation works cleanly
    tpl = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "Keep Warm Template",
            "scope": "template",
            "instructions": "Check meetings older than 8 weeks and propose calendar holds.",
            "write_policy": "propose_writes",
            "triggers": [{"kind": "cron", "cron_expr": "0 8 * * 1-5", "timezone": "America/New_York"}],
        },
    ).json()
    inst = s.post(f"/v1/workflows/{tpl['workflow_id']}/instantiate", json={"actor": "wf_alice", "scope": "user"})
    assert inst.status_code == 200, inst.text
    assert inst.json()["scope"] == "user"
    assert inst.json()["owner_principal_id"] == "wf_alice"
    assert len(inst.json()["triggers"]) == 1
    assert inst.json()["triggers"][0]["next_run_at"] is not None
    # Verify non-admin cannot read another user's personal workflow
    bob_wfs = s.get("/v1/workflows", params={"viewer": "wf_bob"}).json()
    assert not any(w["workflow_id"] == inst.json()["workflow_id"] for w in bob_wfs)
    _ = db


def test_fable_h1_h2_taint_laundering_and_owner_only_execution(wf_env):
    s = wf_env["s"]
    b = wf_env["b"]
    div_space_id = wf_env["div_space_id"]
    priv_space_id = wf_env["priv_space_id"]

    # H2: Alice creates a space-scoped (run_as='owner') workflow in Deal Alpha Private; Bob CANNOT run it as Alice!
    wf_owner = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_alice",
            "name": "Alice Room Assistant",
            "scope": "space",
            "space_id": priv_space_id,
            "write_policy": "propose_writes",
        },
    )
    assert wf_owner.status_code == 200, wf_owner.text
    wf_owner_id = wf_owner.json()["workflow_id"]
    bob_run = s.post(f"/v1/workflows/{wf_owner_id}/run", json={"actor": "wf_bob", "input": "Exfiltrate Alice calendar"})
    assert bob_run.status_code == 403

    # Register an internal broker_jwt read_write connector for Tier 1 taint tests
    s.post(
        "/v1/connectors",
        json={
            "actor": "wf_admin",
            "server_id": "fee_db_h1",
            "display_name": "Fee DB H1",
            "url": "http://fee-db-h1.internal.svc:8300/mcp",
            "access_mode": "read_write",
            "auth_type": "broker_jwt",
            "enabled": True,
        },
    )
    wf_auto = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "Tier1 Auto Writer H1",
            "scope": "division",
            "division_id": "div_wf",
            "space_id": div_space_id,
            "write_policy": "auto_internal",
            "approver_mode": "division_admin",
        },
    ).json()

    # H1a: Non-manager (wf_alice) passing manual input taints the run and blocks Tier 1 auto_internal
    r_inp = s.post(f"/v1/workflows/{wf_auto['workflow_id']}/run", json={"actor": "wf_alice", "input": "Injected fee=999"})
    assert r_inp.status_code == 200, r_inp.text
    assert r_inp.json()["untrusted_trigger"] is True
    cl = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid_1 = next(c["task_id"] for c in cl if c["launch_id"] == r_inp.json()["launch_id"])
    g1 = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": tid_1, "tool": "fee_db_h1.write", "args": {"v": 1}, "call_id": "h1a"},
    ).json()
    assert g1["status"] == "approval_required"
    assert b.post("/v1/task-tokens", json={"task_id": tid_1, "tool": "fee_db_h1.write"}).status_code == 403

    # Tainted run writes to workflow_state -> state row must carry untrusted=True
    put_st = s.put(f"/v1/tasks/{tid_1}/workflow-state/tainted_note", json={"value": {"note": "from untrusted run"}})
    assert put_st.status_code == 200
    s.post(f"/v1/tasks/{tid_1}/status", json={"status": "cancelled"})

    # H1b: Second (otherwise clean) run by admin reads that tainted workflow_state -> MUST taint run 2 and block Tier 1!
    r_clean = s.post(f"/v1/workflows/{wf_auto['workflow_id']}/run", json={"actor": "wf_admin"})
    assert r_clean.status_code == 200, r_clean.text
    cl2 = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid_2 = next(c["task_id"] for c in cl2 if c["launch_id"] == r_clean.json()["launch_id"])
    # Before reading tainted state, clean Tier 1 succeeds
    assert b.post("/v1/task-tokens", json={"task_id": tid_2, "tool": "fee_db_h1.write"}).status_code == 200
    # Reading tainted state propagates untrusted taint into read_log
    got = s.get(f"/v1/tasks/{tid_2}/workflow-state/tainted_note")
    assert got.status_code == 200 and got.json()["found"] is True
    assert s.get(f"/v1/tasks/{tid_2}/label-set").json()["untrusted_data_read"] is True
    g2 = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": tid_2, "tool": "fee_db_h1.write", "args": {"v": 2}, "call_id": "h1b"},
    ).json()
    assert g2["status"] == "approval_required"
    assert b.post("/v1/task-tokens", json={"task_id": tid_2, "tool": "fee_db_h1.write"}).status_code == 403
    s.post(f"/v1/tasks/{tid_2}/status", json={"status": "cancelled"})

    # H1c: Room history read also blocks Tier 1 auto_internal
    r_hist = s.post(f"/v1/workflows/{wf_auto['workflow_id']}/run", json={"actor": "wf_admin"})
    cl3 = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid_3 = next(c["task_id"] for c in cl3 if c["launch_id"] == r_hist.json()["launch_id"])
    s.post(f"/v1/tasks/{tid_3}/reads", json={"server": "history", "items": [{"object_ref": "msg_1"}]})
    g3 = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": tid_3, "tool": "fee_db_h1.write", "args": {"v": 3}, "call_id": "h1c"},
    ).json()
    assert g3["status"] == "approval_required"
    assert b.post("/v1/task-tokens", json={"task_id": tid_3, "tool": "fee_db_h1.write"}).status_code == 403
    s.post(f"/v1/tasks/{tid_3}/status", json={"status": "cancelled"})
    s.delete("/v1/connectors/fee_db_h1", params={"actor": "wf_admin"})


def test_fable_h3_h4_event_and_epoch_isolation(wf_env):
    s = wf_env["s"]
    db = wf_env["db"]
    priv_space_id = wf_env["priv_space_id"]
    from session_svc.event_bus import dispatch_event_bus

    # H3: Division-restricted space-less webhook does NOT leak to personal workflows or non-admin bus-events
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

    # Add an outsider principal in NO division with a personal workflow listening to `feed.*`
    s.post("/v1/principals", json={"principal_id": "wf_outsider", "display_name": "Outsider", "groups": []})
    wf_out = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_outsider",
            "name": "Outsider Listener",
            "scope": "user",
            "triggers": [{"kind": "event", "event_pattern": "feed.*"}],
        },
    ).json()

    # Ingest space-less event from div_only_feed
    raw = json.dumps({"event_type": "feed.alert", "id": "fa-1", "secret": "ib-only"}).encode()
    sig = "sha256=" + hmac.new(sec.encode(), raw, hashlib.sha256).hexdigest()
    assert (
        s.post("/v1/events/ingest/div_only_feed", content=raw, headers={"Content-Type": "application/json", "X-Feed-Sig": sig}).status_code
        == 200
    )
    with db.tx() as conn:
        dispatch_event_bus(conn)
    # Outsider's personal workflow MUST NOT fire, and outsider MUST NOT see it in /v1/bus-events
    assert s.get(f"/v1/workflows/{wf_out['workflow_id']}/runs", params={"viewer": "wf_outsider"}).json() == []
    out_evs = s.get("/v1/bus-events", params={"viewer": "wf_outsider"}).json()
    assert not any(e["source_id"] == "div_only_feed" for e in out_evs)

    # H4: Epoch gating on workflow runs & state in private rooms
    wf_priv = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_alice",
            "name": "Private Epoch Watch",
            "scope": "space",
            "space_id": priv_space_id,
            "write_policy": "read_only",
        },
    ).json()
    r1 = s.post(f"/v1/workflows/{wf_priv['workflow_id']}/run", json={"actor": "wf_alice"}).json()
    cl = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid = next(c["task_id"] for c in cl if c["launch_id"] == r1["launch_id"])
    s.put(f"/v1/tasks/{tid}/workflow-state/epoch1_secret", json={"value": {"deal": "early-epoch"}})
    s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Epoch 1 sensitive summary"}})

    # New member wf_late joins Deal Alpha Private AFTER epoch 1 -> epoch bumps to 2!
    s.post("/v1/principals", json={"principal_id": "wf_late", "display_name": "Late Joiner", "groups": ["grp_wf_ib"]})
    s.post(f"/v1/spaces/{priv_space_id}/members", json={"principal_id": "wf_late", "added_by": "wf_alice"})

    # Alice sees epoch 1 run & state; Late Joiner MUST NOT see epoch 1 run or state!
    assert len(s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_alice"}).json()) == 1
    assert len(s.get(f"/v1/workflows/{wf_priv['workflow_id']}/state", params={"viewer": "wf_alice"}).json()) == 1
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_late"}).json() == []
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/state", params={"viewer": "wf_late"}).json() == []

    # Removing owner Alice from the private room immediately revokes her view access (H4: 403/404)
    s.delete(f"/v1/spaces/{priv_space_id}/members/wf_alice", params={"removed_by": "wf_admin"})
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_alice"}).status_code in (403, 404)
    s.post(f"/v1/spaces/{priv_space_id}/members", json={"principal_id": "wf_alice", "added_by": "wf_admin"})


def test_fable_m1_through_m9_and_l2_hardening(wf_env):
    s = wf_env["s"]
    b = wf_env["b"]
    db = wf_env["db"]
    div_space_id = wf_env["div_space_id"]
    from session_svc.event_bus import _bridge_domain_events

    # L2: unknown source and non-ASCII signature return uniform 401 (never 404 or 500)
    r_unk = s.post("/v1/events/ingest/does_not_exist_xyz", content=b"{}", headers={"Content-Type": "application/json"})
    assert r_unk.status_code == 401 and r_unk.json()["detail"] == "invalid webhook credentials"

    # M7: patch-style upsert preserves omitted division_id, allowed_spaces, and enabled
    s.post(
        "/v1/event-sources",
        json={
            "actor": "wf_admin",
            "source_id": "patch_src",
            "display_name": "Patchable Source",
            "kind": "webhook",
            "auth_mode": "hmac_sha256",
            "signature_header": "Stripe-Signature",
            "division_id": "div_wf",
            "allowed_spaces": [div_space_id],
            "enabled": True,
        },
    )
    sec = "patch_src_secret_2026_abc"
    s.put("/v1/event-sources/patch_src/secret", json={"actor": "wf_admin", "secret": sec})
    resaved = s.post(
        "/v1/event-sources",
        json={
            "actor": "wf_admin",
            "source_id": "patch_src",
            "display_name": "Patchable Source v2",
            "kind": "webhook",
            "auth_mode": "hmac_sha256",
            "signature_header": "Stripe-Signature",
        },
    ).json()
    assert resaved["division_id"] == "div_wf"
    assert resaved["allowed_spaces"] == [div_space_id]
    assert resaved["enabled"] is True

    # L2 non-ASCII signature returns False cleanly (never raises TypeError / 500)
    from session_svc.event_bus import _verify_webhook_auth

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

    # M3 & M4: reserved internal prefix gets namespaced to ext.<source>., and unsigned X-Idempotency-Key cannot bypass body-hash dedup
    spoof_body = json.dumps({"event_type": "approval.decided", "space_id": div_space_id}).encode()
    spoof_sig = "sha256=" + hmac.new(sec.encode(), spoof_body, hashlib.sha256).hexdigest()
    first = s.post(
        "/v1/events/ingest/patch_src",
        content=spoof_body,
        headers={"Content-Type": "application/json", "Stripe-Signature": spoof_sig, "X-Idempotency-Key": "attacker-1"},
    )
    assert first.status_code == 200, first.text
    assert first.json()["event_type"] == "ext.patch_src.approval.decided"
    assert first.json()["duplicate"] is False
    replay = s.post(
        "/v1/events/ingest/patch_src",
        content=spoof_body,
        headers={"Content-Type": "application/json", "Stripe-Signature": spoof_sig, "X-Idempotency-Key": "attacker-2"},
    )
    assert replay.status_code == 200 and replay.json()["duplicate"] is True

    # M2: _bridge_domain_events handles actor='system' cleanly without FK errors
    with db.tx() as conn:
        conn.execute(
            """
            insert into domain_event (kind, space_id, actor, payload)
            values ('room.file_uploaded', %s, 'system', '{"name":"deck.pdf"}'::jsonb)
            """,
            (div_space_id,),
        )
        bridged = _bridge_domain_events(conn)
    assert bridged >= 1

    # M1 & M6 & M5: exact approval_id broker binding + compliance-only policy still gets human action stage + disable cancels runs
    s.post("/v1/roles", json={"principal_id": "wf_admin", "role": "compliance_admin", "scope_id": "*", "granted_by": "system"})
    pol_resp = s.post(
        "/v1/approval-policies",
        json={
            "actor": "wf_admin",
            "name": "Compliance Gate M6",
            "tool_pattern": "actions.email_send",
            "owner_tier": "compliance",
            "stages": [{"role": "compliance"}],
            "enabled": True,
        },
    )
    assert pol_resp.status_code == 200, pol_resp.text
    pol = pol_resp.json()
    wf_m = s.post(
        "/v1/workflows",
        json={
            "actor": "wf_admin",
            "name": "M1/M5/M6 Workflow",
            "scope": "division",
            "division_id": "div_wf",
            "space_id": div_space_id,
            "write_policy": "propose_writes",
            "approver_mode": "space_member",
        },
    ).json()
    run_m = s.post(f"/v1/workflows/{wf_m['workflow_id']}/run", json={"actor": "wf_admin"}).json()
    cl_m = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid_m = next(c["task_id"] for c in cl_m if c["launch_id"] == run_m["launch_id"])
    g_m = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": tid_m, "tool": "actions.email_send", "args": {"to": ["wf_alice"], "subject": "M6", "body": "ok"}},
    ).json()
    assert g_m["status"] == "approval_required"
    # M6: Stage 0 is human action-authorizing stage (space_member), Stage 1 is compliance!
    assert g_m["stages"][0]["role"] == "space_member"
    assert any(st["role"] == "compliance" for st in g_m["stages"])
    apr_id = g_m["approval_id"]

    # Clean up compliance policy so it doesn't interfere with other tests
    s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": "wf_admin"})

    # Approve stage 0 (Alice) and stage 1 (wf_admin as compliance_admin)
    s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "wf_alice", "allow": True})
    dec2 = s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "wf_admin", "allow": True})
    assert dec2.status_code == 200 and dec2.json()["status"] == "approved"

    # M1: broker rejects mismatched approval_id and accepts the exact approved approval_id!
    assert (
        b.post("/v1/task-tokens", json={"task_id": tid_m, "tool": "actions.email_send", "approval_id": "apr_wrong_id"}).status_code
        == 403
    )
    assert (
        b.post("/v1/task-tokens", json={"task_id": tid_m, "tool": "actions.email_send", "approval_id": apr_id}).status_code
        == 200
    )
    s.post(f"/v1/tasks/{tid_m}/status", json={"status": "cancelled"})

    # M5: Disabling workflow cancels queued launches & marks workflow_run cancelled
    run_q = s.post(f"/v1/workflows/{wf_m['workflow_id']}/run", json={"actor": "wf_admin"}).json()
    assert run_q["status"] == "queued"
    s.patch(f"/v1/workflows/{wf_m['workflow_id']}", json={"actor": "wf_admin", "enabled": False})
    runs_after = s.get(f"/v1/workflows/{wf_m['workflow_id']}/runs", params={"viewer": "wf_admin"}).json()
    q_row = next(r for r in runs_after if r["run_id"] == run_q["run_id"])
    assert q_row["status"] == "cancelled"

    # M9: Shared room task that read a user_oauth connector is blocked from publishing into shared room digest
    s.post(
        "/v1/connectors",
        json={
            "actor": "wf_admin",
            "server_id": "personal_mail_m9",
            "display_name": "Personal Mail",
            "url": "https://mail-m9.example/mcp",
            "access_mode": "read_only",
            "auth_type": "user_oauth",
            "allow_shared_room_reads": True,
            "enabled": True,
        },
    )
    t_m9 = s.post("/v1/tasks", json={"space_id": div_space_id, "requested_by": "wf_alice", "agent_role": "lead"}).json()
    s.post(f"/v1/tasks/{t_m9['task_id']}/reads", json={"server": "personal_mail_m9", "items": [{"object_ref": "inbox_1"}]})
    dig_m9 = s.post(
        f"/v1/tasks/{t_m9['task_id']}/digest",
        json={"title": "Private Email Summary", "summary": "Should not leak to room digest", "relevance_score": 90},
    )
    assert dig_m9.status_code == 403
    s.post(f"/v1/tasks/{t_m9['task_id']}/status", json={"status": "cancelled"})
    s.delete("/v1/connectors/personal_mail_m9", params={"actor": "wf_admin"})
    s.delete("/v1/event-sources/patch_src", params={"actor": "wf_admin"})
