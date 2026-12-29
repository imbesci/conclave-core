"""Integration & security tests for Autonomous Workflow Agents, Adaptable Event Bus,
Per-User OAuth Connectors, Human-Authorized Division/Service Writes, and Daily Digest."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import pytest
from conftest import ok


def _wf(s, **kw) -> dict:
    return ok(s.post("/v1/workflows", json={"actor": "wf_admin", **kw}), 200)


def _run_claim(s, wf_id: str, actor: str = "wf_admin", **kw) -> tuple[dict, str]:
    run = ok(s.post(f"/v1/workflows/{wf_id}/run", json={"actor": actor, **kw}), 200)
    claimed = ok(s.post("/v1/launches/claim", json={"limit": 10}))
    mine = [c for c in claimed if c["launch_id"] == run["launch_id"]]
    assert len(mine) == 1
    return run, mine[0]["task_id"]


def _gate(s, task_id: str, tool: str, args: dict, **kw) -> dict:
    return ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": task_id, "tool": tool, "args": args, **kw}), 200)


def _mint(b, task_id: str, tool: str, **kw):
    return b.post("/v1/task-tokens", json={"task_id": task_id, "tool": tool, **kw})


def _connector(s, server_id: str, **kw) -> dict:
    body = {"actor": "wf_admin", "server_id": server_id, "display_name": server_id, "enabled": True, **kw}
    return ok(s.post("/v1/connectors", json=body), 200)


def _user_secret(s, server_id: str, task_id: str, principal_id: str, caller: str = "conclave-agents-worker"):
    return s.get(
        f"/v1/internal/connector-user-secrets/{server_id}",
        params={"task_id": task_id, "principal_id": principal_id},
        headers={"X-Conclave-Service": caller},
    )


def _sig(secret: str, payload: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def _ingest(s, source_id: str, body: bytes, *, header: str = "X-DocuSign-Sig", sig: str | None = None, secret: str | None = None, extra: dict | None = None):
    headers = {"Content-Type": "application/json", **(extra or {})}
    if sig is not None:
        headers[header] = sig
    elif secret is not None:
        headers[header] = _sig(secret, body)
    return s.post(f"/v1/events/ingest/{source_id}", content=body, headers=headers)


def _cancel(s, task_id: str) -> None:
    s.post(f"/v1/tasks/{task_id}/status", json={"status": "cancelled"})


# What `GET /v1/bus-events` gives for each event: the web app and the compliance view read these.
_BUS_EVENT_FIELDS = {
    "bus_event_id", "source_id", "event_type", "subject_ref", "space_id", "epoch", "principal_id", "label_ids", "payload",
    "trust_level", "idempotency_key", "causation_id", "chain_depth", "occurred_at", "received_at", "dispatched",
}  # fmt: skip


@pytest.fixture()
def wf_env(cf):
    s = cf.s
    cf.group("grp_wf_ib", "IB Workflow Group", raw=True)
    cf.group("grp_wf_secret", "Restricted Secret Group", raw=True)

    # Ensure baseline `lead` definition exists without overriding higher versions from other tests.
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*", "docs.*", "crm.*", "actions.*", "sandbox.*",
                    "artifacts.*", "memory.*", "history.*", "room_files.*", "skills.*",
                ],
                "description": "Lead agent",
            },
        )
    )

    for pid, name in (("wf_admin", "Workflow Admin"), ("wf_alice", "Alice Banker"), ("wf_bob", "Bob Analyst")):
        cf.principal(pid, name, groups=["grp_wf_ib"], raw=True)
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": "wf_readonly", "display_name": "ReadOnly User", "groups": ["grp_wf_ib"], "can_act": False},
        )
    )
    cf.role("wf_admin", "platform_admin")
    ok(
        s.post(
            "/v1/divisions",
            json={"actor": "wf_admin", "division_id": "div_wf", "display_name": "IB Workflow Division", "group_ids": ["grp_wf_ib"]},
        )
    )
    cf.role("wf_admin", "division_admin", "div_wf")

    div_space_id = ok(
        s.post("/v1/divisions/div_wf/spaces", json={"actor": "wf_admin", "name": "IB Desk Room", "admission": [["grp_wf_ib"]]}),
        200,
    )["space_id"]
    for member in ("wf_admin", "wf_alice", "wf_bob", "wf_readonly"):
        s.post(f"/v1/spaces/{div_space_id}/members", json={"principal_id": member, "added_by": "wf_admin"})
    priv_space = cf.space("wf_alice", ["wf_bob"], name="Deal Alpha Private")
    # The dispatcher starts at the present: what other tests did in the meantime is not for these workflows.
    from session_svc.event_bus import _pass_over_events

    with cf.tx() as conn:
        _pass_over_events(conn)

    yield {"s": s, "p": cf.p, "b": cf.b, "cf": cf, "div_space_id": div_space_id, "priv_space_id": priv_space}

    # Clean up queued/running launches & triggers so other test files in the shared DB stay clean.
    with cf.tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where purpose = 'workflow' and status in ('queued', 'claimed', 'started')")
        conn.execute("update workflow_trigger set enabled = false")
        conn.execute(
            """update workflow_trigger set batch_event_ids = '{}', batch_max_chain_depth = 0, batch_untrusted = false,
                      batch_attempts = 0, batch_due_at = null, batch_updated_at = null where batch_due_at is not null"""
        )


def test_user_oauth_isolation_shared_room_guard_and_repoint_revocation(wf_env):
    s, cf, div_space_id = wf_env["s"], wf_env["cf"], wf_env["div_space_id"]

    # Register a user_oauth connector with allow_shared_room_reads=False (default)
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

    # Alice connects her personal token; Bob does not
    put = ok(s.put("/v1/connectors/outlook_cal/user-secret", json={"actor": "wf_alice", "token": "oauth_alice_secret_token_99999999"}), 200)
    assert put["connected"] is True and put["key_hint"] == "…9999"

    assert any(c["server_id"] == "outlook_cal" and c["connected"] is True for c in s.get("/v1/principals/wf_alice/connector-connections").json())
    assert any(c["server_id"] == "outlook_cal" and c["connected"] is False for c in s.get("/v1/principals/wf_bob/connector-connections").json())

    # Personal space task owned by Alice -> internal agents-worker fetch succeeds
    personal_space = cf.space("wf_alice", name="Alice Personal", kind="personal")
    t_personal = cf.task(personal_space, "wf_alice")

    # Edge/data/sandbox callers and principal mismatch MUST be denied
    for bad_caller in ("edge", "data", "sandbox"):
        assert _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice", caller=bad_caller).status_code == 403
    assert _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_bob").status_code == 403

    # Valid personal fetch succeeds
    fetched = ok(_user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice"), 200)
    assert fetched == {"configured": True, "token": "oauth_alice_secret_token_99999999"}

    # Shared room guard: Alice's task in division room is BLOCKED while allow_shared_room_reads=False
    t_shared = cf.task(div_space_id, "wf_alice")
    blocked_shared = ok(_user_secret(s, "outlook_cal", t_shared["task_id"], "wf_alice"), 200)
    assert blocked_shared["configured"] is False and blocked_shared["blocked_reason"] == "personal_space_only"

    # Expired token is rejected
    expired_at = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    s.put(
        "/v1/connectors/outlook_cal/user-secret",
        json={"actor": "wf_alice", "token": "oauth_expired_token_123456789012", "expires_at": expired_at},
    )
    exp_res = _user_secret(s, "outlook_cal", t_personal["task_id"], "wf_alice").json()
    assert exp_res["configured"] is False and exp_res["blocked_reason"] == "token_expired"

    # Restore valid token then repoint connector URL origin -> ALL user secrets must be revoked (F5 parity)
    s.put("/v1/connectors/outlook_cal/user-secret", json={"actor": "wf_alice", "token": "oauth_fresh_token_12345678901234"})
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

    # Create a division read/write workflow (`propose_writes`, `space_member` approver mode)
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

    # Trigger manual run and claim it via launcher
    _, task_id = _run_claim(s, wf_data["workflow_id"], actor="wf_alice", input="Check DEF Limited")

    # Task record includes workflow metadata & workflow tools in scope
    t_rec = s.get(f"/v1/tasks/{task_id}").json()
    assert t_rec["workflow_id"] == wf_data["workflow_id"]
    assert {"workflow_state.*", "digest.*", "events.emit"} <= set(t_rec["scope"])

    # Before approval, broker MUST REFUSE to mint actions.email_send for svc:space:...
    assert _mint(b, task_id, "actions.email_send").status_code == 403

    # Tool approval gate parks an approval with human stage `space_member` (NEVER `requester`)
    gdata = _gate(
        s,
        task_id,
        "actions.email_send",
        {"to": ["wf_alice"], "subject": "DEF Limited alert", "body": "Summary of announcement"},
    )
    assert gdata["status"] == "approval_required" and gdata["stages"][0]["role"] == "space_member"
    approval_id = gdata["approval_id"]

    # Still pending -> broker MUST STILL REFUSE to mint; can_act=False member cannot approve
    assert _mint(b, task_id, "actions.email_send").status_code == 403
    assert s.post(f"/v1/approvals/{approval_id}/decide", json={"principal_id": "wf_readonly", "allow": True}).status_code == 403

    # Alice (space_member with can_act=True) sees it in her Inbox and approves it
    inbox = s.get("/v1/inbox", params={"principal_id": "wf_alice"}).json()
    assert any(a["approval_id"] == approval_id for a in inbox["approvals"])

    dec = ok(s.post(f"/v1/approvals/{approval_id}/decide", json={"principal_id": "wf_alice", "allow": True}), 200)
    assert dec["status"] == "approved" and dec["authorized_by"] == "wf_alice"

    # Now broker MINTS the write token and send-check passes because active human Alice authorized it!
    assert _mint(b, task_id, "actions.email_send").status_code == 200
    apr_row = s.get(f"/v1/approvals/{approval_id}").json()
    sc = ok(s.get(f"/v1/approvals/{approval_id}/send-check", params={"args_digest": apr_row["args_digest"]}), 200)
    assert sc["allowed"] is True, sc

    # Deliver workflow answer -> finalizes workflow_run as 'done' and emits workflow.completed
    ok(s.post(f"/v1/tasks/{task_id}/deliver", json={"body": {"text": "Alert sent to Alice."}}), 200)
    assert s.get(f"/v1/workflows/{wf_data['workflow_id']}/runs", params={"viewer": "wf_alice"}).json()[0]["status"] == "done"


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

    # Clean task (zero untrusted reads) -> Tier 1 auto_internal allows broker_jwt write WITHOUT approval
    g_clean = _gate(s, task_id, "fee_db.upsert_fee", {"deal": "Omega", "fee_m": 20}, call_id="c1")
    assert g_clean["status"] == "ok", g_clean
    assert _mint(b, task_id, "fee_db.upsert_fee").status_code == 200

    # actions.* NEVER auto-runs even on clean auto_internal!
    g_act = _gate(s, task_id, "actions.email_send", {"to": ["wf_alice"], "subject": "hi", "body": "yo"})
    assert g_act["status"] == "approval_required" and g_act["stages"][0]["role"] == "division_admin"

    # Untrusted read taints task -> Tier 1 auto_internal drops back to human approval & broker MUST deny!
    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={"server": "event_bus", "items": [{"object_ref": "ext_ev_1", "evidence": {"untrusted": True}}]},
    )
    assert _gate(s, task_id, "fee_db.upsert_fee", {"deal": "Injected", "fee_m": 999}, call_id="c2")["status"] == "approval_required"
    assert _mint(b, task_id, "fee_db.upsert_fee").status_code == 403

    # End task cleanly and verify read_only blocks writes even for human owner
    _cancel(s, task_id)
    wf_ro = _wf(s, actor="wf_alice", name="Alice ReadOnly Watch", scope="user", write_policy="read_only")
    _, tid_ro = _run_claim(s, wf_ro["workflow_id"], actor="wf_alice")
    assert _gate(s, tid_ro, "fee_db.upsert_fee", {"deal": "X"}, call_id="c3")["status"] == "blocked"
    assert _mint(b, tid_ro, "fee_db.upsert_fee").status_code == 403
    _cancel(s, tid_ro)
    s.delete("/v1/connectors/fee_db", params={"actor": "wf_admin"})


def test_event_bus_webhook_hmac_dedup_scope_debounce_and_chain_cap(wf_env):
    from session_svc.event_bus import dispatch_event_bus

    s, cf = wf_env["s"], wf_env["cf"]
    div_space_id, priv_space_id = wf_env["div_space_id"], wf_env["priv_space_id"]

    # Unauthenticated external webhooks MUST be rejected
    assert (
        s.post(
            "/v1/event-sources",
            json={"actor": "wf_admin", "source_id": "bad_open_hook", "display_name": "Open Hook", "kind": "webhook", "auth_mode": "none"},
        ).status_code
        == 400
    )

    # Authenticated HMAC webhook source scoped strictly to div_space_id with custom dot-path mapping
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
            "envelope": {"deal_name": "Project Titan", "room_id": div_space_id, "event_uuid": "evt-titan-001", "status": "signed"},
        }
    ).encode("utf-8")

    # Bad signature -> 401; out-of-scope room -> 403
    assert _ingest(s, "docusign_deals", payload_bytes, sig="sha256=deadbeef").status_code == 401
    bad_scope_bytes = json.dumps(
        {"meta": {"kind": "engagement_letter.signed"}, "envelope": {"deal_name": "Secret", "room_id": priv_space_id, "event_uuid": "evt-bad-1", "status": "signed"}}
    ).encode("utf-8")
    assert _ingest(s, "docusign_deals", bad_scope_bytes, secret=secret).status_code == 403

    # Valid signature -> accepted; second send with same idempotency key -> deduplicated
    ing1 = ok(_ingest(s, "docusign_deals", payload_bytes, secret=secret), 200)
    assert ing1["duplicate"] is False and ing1["event_type"] == "engagement_letter.signed"
    assert ok(_ingest(s, "docusign_deals", payload_bytes, secret=secret), 200)["duplicate"] is True

    # Dispatch event bus -> launches 1 untrusted workflow run; claiming atomically taints read_log
    with cf.tx() as conn:
        assert dispatch_event_bus(conn) >= 1

    runs = s.get(f"/v1/workflows/{wf['workflow_id']}/runs", params={"viewer": "wf_admin"}).json()
    assert len(runs) == 1 and runs[0]["untrusted_trigger"] is True

    claimed = s.post("/v1/launches/claim", json={"limit": 10}).json()
    tid = next(c["task_id"] for c in claimed if c["launch_id"] == runs[0]["launch_id"])
    assert s.get(f"/v1/tasks/{tid}/label-set").json()["untrusted_data_read"] is True

    # Anti-loop depth cap: emitting from depth 3 fails with 409
    cf.sql("update workflow_run set chain_depth = 3 where run_id = %s", runs[0]["run_id"])
    assert s.post("/v1/bus-events/emit", json={"task_id": tid, "event_type": "loop.test", "payload": {}}).status_code == 409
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

    # Persistent workflow_state round-trip
    ok(s.put(f"/v1/tasks/{tid}/workflow-state/last_cursor", json={"value": {"seen_ids": ["a1", "a2"]}}), 200)
    got_st = s.get(f"/v1/tasks/{tid}/workflow-state/last_cursor").json()
    assert got_st["found"] is True and got_st["value"] == {"seen_ids": ["a1", "a2"]}

    # Publish two digest items: high relevance (85) and low relevance (30)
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
            json={"title": "Minor Regional Office Opening", "summary": "Routine local expansion.", "source_name": "Wire", "relevance_score": 30, "tags": ["general"], "dedupe_key": "wire-2"},
        ),
        200,
    )

    # Quiet digest delivery marks run done without posting a chat message to the room
    dlv = ok(s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Published 2 digest items."}}), 200)
    assert dlv["delivered_to"] == "digest" and dlv["message_id"] is None

    # Default sensitivity (50): shows 85, suppresses 30; dialing down to 20 shows 30
    feed_a = s.get("/v1/digest", params={"viewer": "wf_alice"}).json()
    assert any(i["item_id"] == item_high_id for i in feed_a["items"])
    assert not any(i["relevance_score"] == 30 for i in feed_a["items"])
    assert feed_a["suppressed_count"] >= 1
    assert any(i["relevance_score"] == 30 for i in s.get("/v1/digest", params={"viewer": "wf_alice", "min_score": 20}).json()["items"])

    # Alice dismisses item_high_id -> hidden for Alice, STILL active for Bob!
    ok(s.patch(f"/v1/digest/{item_high_id}", json={"actor": "wf_alice", "status": "dismissed"}), 200)
    assert not any(i["item_id"] == item_high_id for i in s.get("/v1/digest", params={"viewer": "wf_alice"}).json()["items"])
    assert any(i["item_id"] == item_high_id for i in s.get("/v1/digest", params={"viewer": "wf_bob"}).json()["items"])

    # Template instantiation works cleanly & non-admin cannot read another user's personal workflow
    tpl = _wf(
        s,
        name="Keep Warm Template",
        scope="template",
        instructions="Check meetings older than 8 weeks and propose calendar holds.",
        write_policy="propose_writes",
        triggers=[{"kind": "cron", "cron_expr": "0 8 * * 1-5", "timezone": "America/New_York"}],
    )
    inst = ok(s.post(f"/v1/workflows/{tpl['workflow_id']}/instantiate", json={"actor": "wf_alice", "scope": "user"}), 200)
    assert inst["scope"] == "user" and inst["owner_principal_id"] == "wf_alice"
    assert len(inst["triggers"]) == 1 and inst["triggers"][0]["next_run_at"] is not None
    assert not any(w["workflow_id"] == inst["workflow_id"] for w in s.get("/v1/workflows", params={"viewer": "wf_bob"}).json())


def test_fable_h1_h2_taint_laundering_and_owner_only_execution(wf_env):
    s, b = wf_env["s"], wf_env["b"]
    div_space_id, priv_space_id = wf_env["div_space_id"], wf_env["priv_space_id"]

    # H2: Alice creates a space-scoped (run_as='owner') workflow in Deal Alpha Private; Bob CANNOT run it as Alice!
    wf_owner = _wf(s, actor="wf_alice", name="Alice Room Assistant", scope="space", space_id=priv_space_id, write_policy="propose_writes")
    assert s.post(f"/v1/workflows/{wf_owner['workflow_id']}/run", json={"actor": "wf_bob", "input": "Exfiltrate Alice calendar"}).status_code == 403

    _connector(s, "fee_db_h1", display_name="Fee DB H1", url="http://fee-db-h1.internal.svc:8300/mcp", access_mode="read_write", auth_type="broker_jwt", is_public_data=True)
    wf_auto = _wf(
        s,
        name="Tier1 Auto Writer H1",
        scope="division",
        division_id="div_wf",
        space_id=div_space_id,
        write_policy="auto_internal",
        approver_mode="division_admin",
    )

    # H1a: Non-manager (wf_alice) passing manual input taints the run and blocks Tier 1 auto_internal
    r_inp, tid_1 = _run_claim(s, wf_auto["workflow_id"], actor="wf_alice", input="Injected fee=999")
    assert r_inp["untrusted_trigger"] is True
    assert _gate(s, tid_1, "fee_db_h1.write", {"v": 1}, call_id="h1a")["status"] == "approval_required"
    assert _mint(b, tid_1, "fee_db_h1.write").status_code == 403
    ok(s.put(f"/v1/tasks/{tid_1}/workflow-state/tainted_note", json={"value": {"note": "from untrusted run"}}), 200)
    _cancel(s, tid_1)

    # H1b: Clean run by admin reads that tainted workflow_state -> MUST taint run 2 and block Tier 1!
    _, tid_2 = _run_claim(s, wf_auto["workflow_id"])
    assert _mint(b, tid_2, "fee_db_h1.write").status_code == 200
    assert ok(s.get(f"/v1/tasks/{tid_2}/workflow-state/tainted_note"), 200)["found"] is True
    assert s.get(f"/v1/tasks/{tid_2}/label-set").json()["untrusted_data_read"] is True
    assert _gate(s, tid_2, "fee_db_h1.write", {"v": 2}, call_id="h1b")["status"] == "approval_required"
    assert _mint(b, tid_2, "fee_db_h1.write").status_code == 403
    _cancel(s, tid_2)

    # H1c: Room history read also blocks Tier 1 auto_internal
    _, tid_3 = _run_claim(s, wf_auto["workflow_id"])
    s.post(f"/v1/tasks/{tid_3}/reads", json={"server": "history", "items": [{"object_ref": "msg_1"}]})
    assert _gate(s, tid_3, "fee_db_h1.write", {"v": 3}, call_id="h1c")["status"] == "approval_required"
    assert _mint(b, tid_3, "fee_db_h1.write").status_code == 403
    _cancel(s, tid_3)
    s.delete("/v1/connectors/fee_db_h1", params={"actor": "wf_admin"})


def test_fable_h3_h4_event_and_epoch_isolation(wf_env):
    from session_svc.event_bus import dispatch_event_bus

    s, cf, priv_space_id = wf_env["s"], wf_env["cf"], wf_env["priv_space_id"]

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

    cf.principal("wf_outsider", "Outsider", raw=True)
    wf_out = _wf(s, actor="wf_outsider", name="Outsider Listener", scope="user", triggers=[{"kind": "event", "event_pattern": "feed.*"}])

    raw = json.dumps({"event_type": "feed.alert", "id": "fa-1", "secret": "ib-only"}).encode()
    assert _ingest(s, "div_only_feed", raw, header="X-Feed-Sig", secret=sec).status_code == 200
    with cf.tx() as conn:
        dispatch_event_bus(conn)
    assert s.get(f"/v1/workflows/{wf_out['workflow_id']}/runs", params={"viewer": "wf_outsider"}).json() == []
    assert not any(e["source_id"] == "div_only_feed" for e in s.get("/v1/bus-events", params={"viewer": "wf_outsider"}).json())

    # H4: Epoch gating on workflow runs & state in private rooms
    wf_priv = _wf(s, actor="wf_alice", name="Private Epoch Watch", scope="space", space_id=priv_space_id, write_policy="read_only")
    _, tid = _run_claim(s, wf_priv["workflow_id"], actor="wf_alice")
    s.put(f"/v1/tasks/{tid}/workflow-state/epoch1_secret", json={"value": {"deal": "early-epoch"}})
    s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Epoch 1 sensitive summary"}})

    # New member wf_late joins Deal Alpha Private AFTER epoch 1 -> epoch bumps to 2!
    cf.principal("wf_late", "Late Joiner", groups=["grp_wf_ib"], raw=True)
    s.post(f"/v1/spaces/{priv_space_id}/members", json={"principal_id": "wf_late", "added_by": "wf_alice"})

    assert len(s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_alice"}).json()) == 1
    assert len(s.get(f"/v1/workflows/{wf_priv['workflow_id']}/state", params={"viewer": "wf_alice"}).json()) == 1
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_late"}).json() == []
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/state", params={"viewer": "wf_late"}).json() == []

    # Removing owner Alice from the private room immediately revokes her view access (H4: 403/404)
    s.delete(f"/v1/spaces/{priv_space_id}/members/wf_alice", params={"removed_by": "wf_admin"})
    assert s.get(f"/v1/workflows/{wf_priv['workflow_id']}/runs", params={"viewer": "wf_alice"}).status_code in (403, 404)
    s.post(f"/v1/spaces/{priv_space_id}/members", json={"principal_id": "wf_alice", "added_by": "wf_admin"})


def test_fable_m1_through_m9_and_l2_hardening(wf_env):
    from session_svc import events
    from session_svc.event_bus import _verify_webhook_auth, dispatch_event_bus

    s, b, cf, div_space_id = wf_env["s"], wf_env["b"], wf_env["cf"], wf_env["div_space_id"]

    # L2: unknown source returns uniform 401 (never 404 or 500)
    r_unk = _ingest(s, "does_not_exist_xyz", b"{}")
    assert r_unk.status_code == 401 and r_unk.json()["detail"] == "invalid webhook credentials"

    # M7: patch-style upsert preserves omitted division_id, allowed_spaces, and enabled
    base_src = {
        "actor": "wf_admin",
        "source_id": "patch_src",
        "kind": "webhook",
        "auth_mode": "hmac_sha256",
        "signature_header": "Stripe-Signature",
    }
    s.post("/v1/event-sources", json={**base_src, "display_name": "Patchable Source", "division_id": "div_wf", "allowed_spaces": [div_space_id], "enabled": True})
    sec = "patch_src_secret_2026_abc"
    s.put("/v1/event-sources/patch_src/secret", json={"actor": "wf_admin", "secret": sec})
    resaved = s.post("/v1/event-sources", json={**base_src, "display_name": "Patchable Source v2"}).json()
    assert resaved["division_id"] == "div_wf" and resaved["allowed_spaces"] == [div_space_id] and resaved["enabled"] is True

    # L2: non-ASCII signature returns False cleanly (never raises TypeError / 500)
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

    # M3 & M4: reserved internal prefix namespaced to ext.<source>.; unsigned X-Idempotency-Key cannot bypass body-hash dedup
    spoof_body = json.dumps({"event_type": "approval.decided", "space_id": div_space_id}).encode()
    first = ok(_ingest(s, "patch_src", spoof_body, header="Stripe-Signature", secret=sec, extra={"X-Idempotency-Key": "attacker-1"}), 200)
    assert first["event_type"] == "ext.patch_src.approval.decided" and first["duplicate"] is False
    replay = ok(_ingest(s, "patch_src", spoof_body, header="Stripe-Signature", secret=sec, extra={"X-Idempotency-Key": "attacker-2"}), 200)
    assert replay["duplicate"] is True

    # M2: an event whose actor is 'system' is read as a bus event of nobody's, without FK errors
    with cf.tx() as conn:
        sys_ev = events.emit(conn, "file.uploaded", space_id=div_space_id, actor="system", ref_id="deck.pdf", payload={"name": "deck.pdf"})
    with cf.tx() as conn:
        dispatch_event_bus(conn)
    listed = ok(s.get("/v1/bus-events", params={"viewer": "wf_admin", "event_type": "room.file_uploaded", "limit": 100}))
    shown = next(e for e in listed if e["idempotency_key"] == f"dom:{sys_ev}")
    assert (shown["source_id"], shown["principal_id"], shown["subject_ref"], shown["dispatched"]) == ("internal", None, "deck.pdf", True)
    assert shown["payload"] == {"ref_id": "deck.pdf", "actor": "system", "epoch": None, "name": "deck.pdf"}
    assert (shown["trust_level"], shown["chain_depth"], shown["causation_id"]) == ("internal_verified", 0, "")
    assert set(shown) == _BUS_EVENT_FIELDS and all(set(e) == _BUS_EVENT_FIELDS for e in listed)

    # M1 & M6 & M5: exact approval_id broker binding + compliance-only policy still gets human action stage + disable cancels runs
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
    assert g_m["stages"][0]["role"] == "space_member" and any(st["role"] == "compliance" for st in g_m["stages"])
    apr_id = g_m["approval_id"]

    # Clean up compliance policy so it doesn't interfere with other tests
    s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": "wf_admin"})

    # Approve stage 0 (Alice) and stage 1 (wf_admin as compliance_admin)
    s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "wf_alice", "allow": True})
    assert ok(s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "wf_admin", "allow": True}), 200)["status"] == "approved"

    # M1: broker rejects mismatched approval_id and accepts the exact approved approval_id!
    assert _mint(b, tid_m, "actions.email_send", approval_id="apr_wrong_id").status_code == 403
    assert _mint(b, tid_m, "actions.email_send", approval_id=apr_id).status_code == 200
    _cancel(s, tid_m)

    # M5: Disabling workflow cancels queued launches & marks workflow_run cancelled
    run_q = s.post(f"/v1/workflows/{wf_m['workflow_id']}/run", json={"actor": "wf_admin"}).json()
    assert run_q["status"] == "queued"
    s.patch(f"/v1/workflows/{wf_m['workflow_id']}", json={"actor": "wf_admin", "enabled": False})
    runs_after = s.get(f"/v1/workflows/{wf_m['workflow_id']}/runs", params={"viewer": "wf_admin"}).json()
    assert next(r for r in runs_after if r["run_id"] == run_q["run_id"])["status"] == "cancelled"

    # M9: Shared room task that read a user_oauth connector is blocked from publishing into shared room digest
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
    ok(s.post(f"/v1/tasks/{t_m9['task_id']}/reads", json={"server": "personal_mail_m9", "items": [{"object_ref": "inbox_1"}]}), 200)
    assert (
        s.post(
            f"/v1/tasks/{t_m9['task_id']}/digest",
            json={"title": "Private Email Summary", "summary": "Should not leak to room digest", "relevance_score": 90},
        ).status_code
        == 403
    )
    _cancel(s, t_m9["task_id"])
    s.delete("/v1/connectors/personal_mail_m9", params={"actor": "wf_admin"})
    s.delete("/v1/event-sources/patch_src", params={"actor": "wf_admin"})


def test_a_persons_own_workflow_fires_only_on_what_they_did_themselves(wf_env):
    """Events of the platform's own are read straight from `domain_event`: who did it is still worked out, so one
    person's workflow never runs on another's message or upload."""
    from session_svc import events
    from session_svc.event_bus import dispatch_event_bus

    s, cf, div_space_id = wf_env["s"], wf_env["cf"], wf_env["div_space_id"]
    trigger = {"kind": "event", "event_pattern": "document.added,room.message_posted", "concurrency_mode": "queue"}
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
        return sorted(r["ref_id"] for r in cf.sql("select ref_id from domain_event where bus_event_id = any(%s)", ids))

    with cf.tx() as conn:
        # In no room, by Alice: hers alone. By nobody in particular: everybody's.
        events.emit(conn, "document.added", ref_id="own_alice", actor="wf_alice")
        events.emit(conn, "document.added", ref_id="own_feed")
        # In Alice's own space, by Bob: not Alice's workflow (he did it), and not Bob's (it is not his space).
        events.emit(conn, "message.posted", ref_id="own_bob_in_alices", space_id=home["wf_alice"], actor="wf_bob")
        events.emit(conn, "message.posted", ref_id="own_alice_in_alices", space_id=home["wf_alice"], actor="wf_alice")
        # In a room they share: no workflow of a person's own runs on it.
        events.emit(conn, "message.posted", ref_id="own_shared", space_id=div_space_id, actor="wf_alice")
    with cf.tx() as conn:
        assert dispatch_event_bus(conn) == 4
    assert fired("wf_alice") == ["own_alice", "own_alice_in_alices", "own_feed"]
    assert fired("wf_bob") == ["own_feed"]
    # Only what matched was given an id for a run to name it by.
    named = cf.sql("select ref_id from domain_event where ref_id like 'own\\_%%' and bus_event_id is not null order by ref_id")
    assert [r["ref_id"] for r in named] == ["own_alice", "own_alice_in_alices", "own_feed"]
    # The run is told what happened as before: the type, what it refers to, and the event's own details.
    run = ok(s.get(f"/v1/workflows/{mine['wf_bob']['workflow_id']}/runs", params={"viewer": "wf_bob"}))[0]
    prompt = cf.sql("select prompt from agent_launch where launch_id = %s", run["launch_id"])[0]["prompt"]
    assert '"type": "document.added"' in prompt and '"subject": "own_feed"' in prompt and '"source": "internal"' in prompt
    for wf in mine.values():
        s.patch(f"/v1/workflows/{wf['workflow_id']}", json={"actor": wf["owner_principal_id"], "enabled": False})


def test_nothing_from_outside_reaches_the_readers_of_the_platforms_own_events(wf_env, monkeypatch):
    """An agent or a webhook may call its event `task.finished` or `message.posted`. It is still an event from outside:
    notifications, checks, monitors and run results never read it, and no trigger for the room's events fires on it."""
    import psycopg
    from session_svc import events
    from session_svc.app import db
    from session_svc.event_bus import dispatch_event_bus
    from session_svc.jobs import run_job
    from session_svc.monitor_events import _MONITOR_EVENT_KINDS
    from session_svc.notify_events import KINDS as NOTIFY_KINDS

    s, cf, div_space_id = wf_env["s"], wf_env["cf"], wf_env["div_space_id"]
    readers = {"notification-events": "notifications", "verify-new-answers": "verification", "monitor-events": "monitors",
               "launch-outcomes": "launch-outcomes"}  # fmt: skip
    probes = {"spoof_notify": NOTIFY_KINDS, "spoof_monitors": set(_MONITOR_EVENT_KINDS), "spoof_results": {"task.finished"},
              "spoof_checks": {"message.posted"}, "spoof_named": {"bus.external"}, "spoof_all": None}  # fmt: skip
    for job in readers:
        run_job(db, job)  # each reader stands at the present
    with cf.tx() as conn:
        for probe in (*probes, "spoof_bus"):
            events.drain(conn, probe)

    s.post("/v1/event-sources", json={"actor": "wf_admin", "source_id": "spoof_feed", "display_name": "Spoof feed", "kind": "webhook",
                                      "auth_mode": "hmac_sha256", "signature_header": "X-Feed-Sig"})  # fmt: skip
    s.put("/v1/event-sources/spoof_feed/secret", json={"actor": "wf_admin", "secret": "spoof_feed_secret_2026"})
    listener = _wf(
        s, name="Room listener", scope="division", division_id="div_wf", space_id=div_space_id,
        triggers=[{"kind": "event", "event_pattern": "room.*,approval.*,workflow.*,message.posted", "source_filter": "internal",
                   "concurrency_mode": "queue"}],
    )  # fmt: skip
    task = cf.task(div_space_id, "wf_alice")
    emit = lambda **body: s.post("/v1/bus-events/emit", json={"payload": {"status": "done"}, **body})
    for kind in ("task.finished", "message.posted", "file.uploaded"):
        sent = ok(emit(task_id=task["task_id"], event_type=kind, subject_ref="spoof"))
        assert sent["duplicate"] is False and sent["event_type"] == kind and sent["bus_event_id"].startswith("bev_")
        hook = json.dumps({"event_type": kind, "id": "spoof", "space_id": div_space_id}).encode()
        assert ok(_ingest(s, "spoof_feed", hook, header="X-Feed-Sig", secret="spoof_feed_secret_2026"))["event_type"] == kind
    # A name the platform keeps for itself is refused, and so is an event that is for no task at all.
    assert emit(task_id=task["task_id"], event_type="room.message_posted").status_code == 400
    assert emit(event_type="deal.signed", space_id=div_space_id).status_code == 400
    rows = cf.sql("select kind, source_id, bus_event_type, trust_level from domain_event where subject_ref = 'spoof'")
    assert len(rows) == 6 and {(r["kind"], r["trust_level"]) for r in rows} == {("bus.external", "external_untrusted")}
    assert {r["source_id"] for r in rows} == {"agent", "spoof_feed"}

    # The database itself keeps the two apart, whoever writes.
    for kind, source, own_type in (("message.posted", "agent", ""), ("message.posted", "agent", "message.posted"),
                                   ("bus.external", "internal", ""), ("bus.external", "agent", "")):  # fmt: skip
        with pytest.raises(psycopg.errors.CheckViolation), cf.tx() as conn:
            conn.execute("insert into domain_event (kind, source_id, bus_event_type) values (%s, %s, %s)", (kind, source, own_type))

    # The readers themselves: none asks for what comes from outside, and none is given any of it.
    seen: dict[str, list[dict]] = {}
    real = events.drain

    def watched(conn, consumer, **kw):
        got = real(conn, consumer, **kw)
        assert consumer not in readers.values() or not kw.get("include_external", False)
        seen.setdefault(consumer, []).extend(got)
        return got

    monkeypatch.setattr(events, "drain", watched)
    for job in readers:
        run_job(db, job)
    assert set(seen) >= set(readers.values())
    assert all(e["source_id"] == "internal" and e["kind"] != "bus.external" for got in seen.values() for e in got)
    monkeypatch.setattr(events, "drain", real)
    with cf.tx() as conn:
        for probe, kinds in probes.items():
            assert not [e for e in events.drain(conn, probe, kinds=kinds) if e["source_id"] != "internal"], probe
        got = events.drain(conn, "spoof_bus", kinds={"bus.external"}, include_external=True)
        assert sorted(e["bus_event_type"] for e in got if e["subject_ref"] == "spoof") == sorted(["task.finished", "message.posted", "file.uploaded"] * 2)

    # And no trigger for the platform's own events fires on them.
    with cf.tx() as conn:
        dispatch_event_bus(conn)
    assert ok(s.get(f"/v1/workflows/{listener['workflow_id']}/runs", params={"viewer": "wf_admin"})) == []
    listed = [e for e in ok(s.get("/v1/bus-events", params={"viewer": "wf_admin", "limit": 100})) if e["subject_ref"] == "spoof"]
    assert len(listed) == 6 and {e["source_id"] for e in listed} == {"agent", "spoof_feed"}
    assert all(e["dispatched"] and set(e) == _BUS_EVENT_FIELDS for e in listed)
    _cancel(s, task["task_id"])
    s.patch(f"/v1/workflows/{listener['workflow_id']}", json={"actor": "wf_admin", "enabled": False})
    s.delete("/v1/event-sources/spoof_feed", params={"actor": "wf_admin"})
