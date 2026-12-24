"""Tests for High-ROI Quick Wins in conclave-core:
1. Multi-compartment ethical walls (`barrier_conflict` CRUD + Cedar enforcement + wall-crossing override)
2. Division `allow_cross_division_rooms = false` enforcement across create/invite/check-invite
3. Approval TTL expiration (`status='expired'`), 4-eyes `peer` stage approver, written `reason`, and past-decider history
4. `sandbox.snapshot` covered by `sandbox.export` approval policies (policy engine + broker)
5. Compliance-scoped Audit / Token-Mint / Entitlement Investigation Explorer (zero-god-mode scrubbing + no search oracle)
6. Task `usage` persistence, `division_budgets` in runtime config, and >7KB `LiveHub` spillover
"""

from __future__ import annotations

import json
import os

import psycopg
import pytest


@pytest.fixture(scope="module")
def qw_world(apps):
    s, p = apps["session"], apps["policy"]
    for gid, name, allow_rel in [
        ("qw-res", "QW Research", True),
        ("qw-cr", "QW Credit", True),
        ("qw-eq", "QW Equities", True),
    ]:
        s.post("/v1/groups", json={"group_id": gid, "display_name": name, "allow_release": allow_rel}).raise_for_status()

    people = [
        ("qw_comp", "QW Compliance", "public", True, ["qw-res"]),
        ("qw_plat", "QW Platform", "public", False, ["qw-res"]),
        ("qw_alpha", "QW Alpha", "deal:alpha", False, ["qw-res", "qw-cr"]),
        ("qw_beta", "QW Beta", "deal:beta", False, ["qw-res", "qw-cr"]),
        ("qw_cr1", "QW Credit One", "public", False, ["qw-res", "qw-cr"]),
        ("qw_cr2", "QW Credit Two", "public", False, ["qw-res", "qw-cr"]),
        ("qw_eq1", "QW Equities One", "public", False, ["qw-res", "qw-eq"]),
    ]
    for pid, name, barrier, is_comp, gs in people:
        s.post(
            "/v1/principals",
            json={
                "principal_id": pid,
                "display_name": name,
                "barrier": barrier,
                "is_compliance": is_comp,
                "groups": gs,
            },
        ).raise_for_status()

    s.post("/v1/roles", json={"principal_id": "qw_comp", "role": "compliance_admin", "scope_id": "*"}).raise_for_status()
    s.post("/v1/roles", json={"principal_id": "qw_plat", "role": "platform_admin", "scope_id": "*"}).raise_for_status()

    s.post(
        "/v1/divisions",
        json={
            "division_id": "qw_div_credit",
            "display_name": "QW Credit Division",
            "group_ids": ["qw-cr"],
            "enabled_tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"],
            "token_budget_per_task": 25000,
            "allow_cross_division_rooms": False,
        },
    ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "division_id": "qw_div_equities",
            "display_name": "QW Equities Division",
            "group_ids": ["qw-eq"],
            "enabled_tools": ["store1.*", "docs.*", "sandbox.*"],
            "token_budget_per_task": 50000,
            "allow_cross_division_rooms": True,
        },
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "qw_lead",
            "version": 1,
            "tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"],
        },
    ).raise_for_status()
    return {
        "cr": p.post("/v1/labels:intern", json={"all_of": ["qw-cr"]}).json()["label_id"],
    }


def test_multi_compartment_ethical_walls(apps, qw_world):
    s = apps["session"]
    # Non-compliance cannot add or delete barrier conflicts.
    assert (
        s.post(
            "/v1/barriers/conflicts",
            json={"actor": "qw_cr1", "barrier_a": "deal:alpha", "barrier_b": "deal:beta", "description": "no"},
        ).status_code
        == 403
    )
    # Default private/public wall cannot be removed even by Compliance.
    assert (
        s.delete(
            "/v1/barriers/conflicts",
            params={"actor": "qw_comp", "barrier_a": "private", "barrier_b": "public"},
        ).status_code
        == 403
    )

    # Compliance establishes deal:alpha <-> deal:beta ethical wall.
    added = s.post(
        "/v1/barriers/conflicts",
        json={
            "actor": "qw_comp",
            "barrier_a": "deal:beta",
            "barrier_b": "deal:alpha",
            "description": "Competing M&A bids",
        },
    )
    assert added.status_code == 200, added.text
    assert added.json()["barrier_a"] == "deal:alpha" and added.json()["barrier_b"] == "deal:beta"

    listed = s.get("/v1/barriers/conflicts", params={"viewer": "qw_comp"}).json()
    assert any(r["barrier_a"] == "deal:alpha" and r["barrier_b"] == "deal:beta" for r in listed)

    # Creating a room with both deal:alpha and deal:beta is blocked by Cedar!
    blocked = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Conflict Deal", "created_by": "qw_alpha", "members": ["qw_beta"]},
    )
    assert blocked.status_code == 403

    # Room with qw_alpha alone succeeds, inviting qw_beta is blocked, check-invite reports blocked.
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Alpha Only", "created_by": "qw_alpha", "members": []},
    ).json()
    sid = room["space_id"]
    assert (
        s.post(f"/v1/spaces/{sid}/members", json={"principal_id": "qw_beta", "added_by": "qw_alpha"}).status_code
        == 403
    )
    chk = s.post(
        "/v1/spaces/check-invite",
        json={"inviter": "qw_alpha", "candidate": "qw_beta", "space_id": sid},
    ).json()
    assert chk["allowed"] is False

    # Compliance wall-crossing overrides the deal conflict cleanly!
    wc = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": "qw_beta",
            "space_id": sid,
            "requested_by": "qw_alpha",
            "purpose": "Conflict waiver cleared",
            "duration_hours": 12,
        },
    ).json()
    dec = s.post(
        f"/v1/wall-crossings/{wc['crossing_id']}/decide",
        json={"approver": "qw_comp", "allow": True},
    )
    assert dec.status_code == 200 and dec.json()["status"] == "approved"
    assert "qw_beta" in s.get(f"/v1/spaces/{sid}").json()["members"]

    # Removing the custom deal wall restores direct room creation.
    rm = s.delete(
        "/v1/barriers/conflicts",
        params={"actor": "qw_comp", "barrier_a": "deal:alpha", "barrier_b": "deal:beta"},
    )
    assert rm.status_code == 200 and rm.json()["deleted"] is True
    ok_after = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Post-wall Room", "created_by": "qw_alpha", "members": ["qw_beta"]},
    )
    assert ok_after.status_code == 200, ok_after.text


def test_cross_division_room_restriction(apps, qw_world):
    s = apps["session"]
    # qw_div_credit has allow_cross_division_rooms = False -> qw_cr1 (Credit) + qw_eq1 (Equities) blocked.
    denied = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Cross Div Blocked", "created_by": "qw_cr1", "members": ["qw_eq1"]},
    )
    assert denied.status_code == 403
    assert "cross-division" in denied.text.lower()

    chk = s.post(
        "/v1/spaces/check-invite",
        json={"inviter": "qw_cr1", "candidate": "qw_eq1"},
    ).json()
    assert chk["allowed"] is False and "cross-division" in (chk["reason"] or "").lower()

    # Same-division room (qw_cr1 + qw_cr2) succeeds, but inviting qw_eq1 into it is blocked.
    ok_room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Credit Same Div", "created_by": "qw_cr1", "members": ["qw_cr2"]},
    )
    assert ok_room.status_code == 200, ok_room.text
    sid = ok_room.json()["space_id"]
    assert (
        s.post(f"/v1/spaces/{sid}/members", json={"principal_id": "qw_eq1", "added_by": "qw_cr1"}).status_code
        == 403
    )


def test_approval_ttl_peer_four_eyes_rationale_and_history(apps, qw_world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "4-Eyes Room", "created_by": "qw_cr1", "members": ["qw_cr2"]},
    ).json()
    sid = room["space_id"]

    # Create a 4-eyes peer approval policy with 60m TTL on actions.email_send for this room.
    pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "qw_comp",
            "name": "QW 4-Eyes Peer Email Gate",
            "owner_tier": "compliance",
            "space_id": sid,
            "tool_pattern": "actions.email_send",
            "ttl_minutes": 60,
            "stages": [{"role": "peer"}],
            "enabled": True,
        },
    )
    assert pol.status_code == 200, pol.text
    pol_id = pol.json()["policy_id"]
    assert pol.json()["ttl_minutes"] == 60

    try:
        t = s.post(
            "/v1/tasks",
            json={"space_id": sid, "requested_by": "qw_cr1", "agent_role": "qw_lead"},
        ).json()
        apr = s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:peer1",
                "summary": {"action": "Send client note", "to": ["client@example.com"]},
            },
        ).json()
        aid = apr["approval_id"]
        assert apr["expires_at"] is not None

        # Requester (qw_cr1) CANNOT self-approve a peer (4-eyes) stage; outsider (qw_eq1) cannot either!
        assert (
            s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": "qw_cr1", "allow": True}).status_code
            == 403
        )
        assert (
            s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": "qw_eq1", "allow": True}).status_code
            == 403
        )

        # Peer (qw_cr2) sees it in inbox and pending approvals, and approves with written rationale!
        inbox_cr2 = s.get("/v1/inbox", params={"principal_id": "qw_cr2"}).json()
        assert any(a["approval_id"] == aid for a in inbox_cr2["approvals"])

        decided = s.post(
            f"/v1/approvals/{aid}/decide",
            json={
                "principal_id": "qw_cr2",
                "allow": True,
                "reason": "Checked figures against Q4 credit book",
            },
        )
        assert decided.status_code == 200, decided.text
        assert decided.json()["status"] == "approved"
        assert decided.json()["decision_reason"] == "Checked figures against Q4 credit book"
        assert decided.json()["stages"][0]["reason"] == "Checked figures against Q4 credit book"

        # Historical list_approvals(status='approved') returns the item to the stage decider!
        hist = s.get("/v1/approvals", params={"principal_id": "qw_cr2", "status": "approved"}).json()
        assert any(a["approval_id"] == aid for a in hist)

        # Now verify TTL auto-expiration rejects late approval with 409 and flips status='expired'.
        apr2 = s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:peer_exp",
                "summary": {"action": "Stale email"},
            },
        ).json()
        aid2 = apr2["approval_id"]
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True) as conn:
            conn.execute(
                "update approval set expires_at = now() - interval '2 minutes' where approval_id = %s",
                (aid2,),
            )
        late = s.post(f"/v1/approvals/{aid2}/decide", json={"principal_id": "qw_cr2", "allow": True})
        assert late.status_code == 409
        fetched = s.get(f"/v1/approvals/{aid2}", params={"viewer": "qw_cr1"}).json()
        assert fetched["status"] == "expired"
    finally:
        s.delete(f"/v1/approval-policies/{pol_id}", params={"actor": "qw_comp"})


def test_sandbox_snapshot_covered_by_sandbox_export_policy(apps, qw_world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Snapshot Gate Room", "created_by": "qw_cr1", "members": []},
    ).json()
    sid = room["space_id"]
    pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "qw_comp",
            "name": "QW Export Gate",
            "owner_tier": "compliance",
            "space_id": sid,
            "tool_pattern": "sandbox.export",
            "stages": [{"role": "compliance"}],
            "enabled": True,
        },
    ).json()
    try:
        sim = s.post(
            "/v1/policies/simulate-approval",
            json={"actor": "qw_comp", "tool": "sandbox.snapshot", "space_id": sid},
        ).json()
        assert sim["required"] is True
        assert any(p["policy_id"] == pol["policy_id"] for p in sim["matched_policies"])
    finally:
        s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": "qw_comp"})


def test_compliance_audit_explorer_redacts_private_bodies_and_blocks_search_oracle(apps, qw_world):
    s, b = apps["session"], apps["broker"]
    # Post a secret message in qw_cr1's personal space & mint a broker token.
    secret_phrase = "PERSONAL_SECRET_CANARY_99812"
    s.post(
        "/v1/spaces/personal_qw_cr1/messages",
        json={"author": "qw_cr1", "kind": "chat", "body": {"text": secret_phrase}},
    ).raise_for_status()
    t = s.post(
        "/v1/tasks",
        json={"space_id": "personal_qw_cr1", "requested_by": "qw_cr1", "agent_role": "qw_lead"},
    ).json()
    mint = b.post("/v1/task-tokens", json={"task_id": t["task_id"], "tool": "store1.search"})
    assert mint.status_code == 200

    # Non-compliance receives 403 on all three explorer endpoints.
    for path in ("/v1/audit/events", "/v1/audit/token-mints", "/v1/audit/entitlements"):
        assert s.get(path, params={"actor": "qw_cr1"}).status_code == 403

    # Compliance sees events, but personal/private message bodies are redacted AND q cannot oracle-match them!
    oracle = s.get("/v1/audit/events", params={"actor": "qw_comp", "stream": "message", "q": secret_phrase}).json()
    assert oracle["events"] == [], "Compliance q filter must never act as a search oracle on private rooms"

    msgs = s.get(
        "/v1/audit/events", params={"actor": "qw_comp", "stream": "message", "q": "personal_qw_cr1"}
    ).json()
    assert msgs["events"], "metadata search by space_id still works for Compliance investigation"
    assert secret_phrase not in json.dumps(msgs["events"])
    assert any(e["record"].get("body", {}).get("_redacted") is True for e in msgs["events"])

    # Compliance can inspect token mints and entitlement events.
    mints = s.get("/v1/audit/token-mints", params={"actor": "qw_comp", "task_id": t["task_id"]}).json()
    assert any(m["tool"] == "store1.search" and m["decision"] == "allowed" for m in mints["mints"])
    ents = s.get("/v1/audit/entitlements", params={"actor": "qw_comp"}).json()
    assert "events" in ents


def test_task_usage_budget_config_and_live_spillover(apps, qw_world):
    s, b = apps["session"], apps["broker"]
    cfg = s.get("/v1/config/runtime").json()
    assert cfg["division_budgets"]["qw_div_credit"] == 25000
    assert cfg["division_budgets"]["qw_div_equities"] == 50000

    t = s.post(
        "/v1/tasks",
        json={"space_id": "personal_qw_cr1", "requested_by": "qw_cr1", "agent_role": "qw_lead"},
    ).json()
    b.post("/v1/task-tokens", json={"task_id": t["task_id"], "tool": "store1.search"}).raise_for_status()
    usage_payload = {
        "input_tokens": 1200,
        "output_tokens": 350,
        "cache_read_tokens": 400,
        "total_tokens": 1950,
        "cost_usd": 0.0085,
        "latency_ms": 2150,
    }
    deliv = s.post(
        f"/v1/tasks/{t['task_id']}/deliver",
        json={"body": {"text": "Usage recorded."}, "author": "agent:qw_lead", "usage": usage_payload},
    )
    assert deliv.status_code == 200, deliv.text
    details = s.get(f"/v1/tasks/{t['task_id']}/details", params={"viewer": "qw_cr1"}).json()
    assert details["usage"]["total_tokens"] == 1950
    assert details["task"]["usage"]["cost_usd"] == pytest.approx(0.0085)
    assert any(m["tool"] == "store1.search" for m in details["token_mints"])

    # Verify LiveHub >7KB spillover writes to live_frame_spillover and loads intact.
    from conclave_db import Database
    from session_svc.live import LiveHub

    db = Database(os.environ["CONCLAVE_APP_DB_URL"])
    hub = LiveHub()
    big_text = "X" * 12_000
    with db.tx() as conn:
        hub.publish_stream(
            space_id="personal_qw_cr1",
            task_id=t["task_id"],
            epoch=1,
            kind="token",
            delta=big_text,
            conn=conn,
        )
    row = db.one("select frame_id, payload from live_frame_spillover order by created_at desc limit 1")
    assert row is not None
    assert row["payload"]["space_id"] == "personal_qw_cr1"
    assert row["payload"]["delta"] == big_text
