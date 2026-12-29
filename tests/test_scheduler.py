"""Tests for the Playbook Scheduler, read-only desk service principals, run-over-run diff engine, and Inbox alerts."""

from __future__ import annotations

import pytest


def test_extract_metrics_and_compute_run_diff_unit():
    from session_svc.scheduler import compute_run_diff, extract_metrics
    base_text = (
        "Here is what I found:\n"
        "- Northwind exposure: $15m (exp-northwind)\n"
        "- Covenant headroom: 4.5% (memo-northwind-cc)\n"
    )
    m1 = extract_metrics(base_text, [{"server": "store1", "object_ref": "exp-northwind"}])
    assert "exp-northwind" in m1["items"]
    assert m1["sources"] == ["store1:exp-northwind"]
    assert m1["numbers"]["northwind exposure"] == 15_000_000.0
    assert m1["numbers"]["covenant headroom (%)"] == 4.5

    # Baseline is always material.
    d_base = compute_run_diff(None, m1, threshold_pct=5.0)
    assert d_base["baseline"] is True and d_base["material"] is True

    # Identical run is non-material.
    d_same = compute_run_diff(m1, m1, threshold_pct=5.0)
    assert d_same["material"] is False and d_same["changed"] is False

    # Small numeric move (1.3% < 5% threshold) with same findings stays non-material (M1)!
    small_move = (
        "Here is what I found:\n"
        "- Northwind exposure: $15.2m (exp-northwind)\n"
        "- Covenant headroom: 4.5% (memo-northwind-cc)\n"
    )
    m_small = extract_metrics(small_move, [{"server": "store1", "object_ref": "exp-northwind"}])
    d_small = compute_run_diff(m1, m_small, threshold_pct=5.0)
    assert d_small["numeric_deltas"] == []
    assert d_small["material"] is False

    # M1 + H9 + L1: Accounting negatives, comma decimals, bullet dashes, numbered lists, Infinity overflow, negative % sign!
    edge_text = (
        "- $100M total exposure\n"
        "Northwind - $50M position\n"
        "Loss: ($50M)\n"
        "Large exposure: $1,234.56M\n"
        "1. Ranked Exposure: $50M\n"
        "Q1 2026 Revenue: $80M\n"
        f"Huge ID: {'9' * 350}\n"
    )
    m_edge = extract_metrics(edge_text)
    assert m_edge["numbers"]["total exposure"] == 100_000_000.0
    assert m_edge["numbers"]["northwind"] == 50_000_000.0
    assert m_edge["numbers"]["loss"] == -50_000_000.0
    assert m_edge["numbers"]["large exposure"] == 1_234_560_000.0
    assert m_edge["numbers"]["ranked exposure"] == 50_000_000.0
    assert m_edge["numbers"]["q1 2026 revenue"] == 80_000_000.0
    assert "huge id" not in m_edge["numbers"]

    d_drop = compute_run_diff(
        {"items": [], "sources": [], "numbers": {"exposure": 100.0}, "content_sha256": "a"},
        {"items": [], "sources": [], "numbers": {"exposure": 50.0}, "content_sha256": "b"},
        threshold_pct=5.0,
    )
    assert d_drop["material"] is True
    assert any("-50.0%" in r for r in d_drop["reasons"])

    # Material jump (+66% exposure + new source + new finding) triggers escalation!
    big_move = (
        "Here is what I found:\n"
        "- Northwind exposure: $25m (exp-northwind)\n"
        "- Covenant headroom: 4.5% (memo-northwind-cc)\n"
        "- Harbor downgrade alert (doc-harbor)\n"
    )
    m_big = extract_metrics(
        big_move,
        [
            {"server": "store1", "object_ref": "exp-northwind"},
            {"server": "docs", "object_ref": "doc-harbor"},
        ],
    )
    d_big = compute_run_diff(m1, m_big, threshold_pct=5.0)
    assert d_big["material"] is True
    assert "doc-harbor" in d_big["added_items"]
    assert "docs:doc-harbor" in d_big["added_sources"]
    assert any(nd["metric"] == "northwind exposure" and nd["pct_change"] > 50 for nd in d_big["numeric_deltas"])


@pytest.fixture(scope="module")
def sched_world(apps):
    s, p = apps["session"], apps["policy"]
    for gid, name in [("sch-res", "Research"), ("sch-cr", "Credit"), ("sch-eq", "Equities")]:
        s.post("/v1/groups", json={"group_id": gid, "display_name": name, "allow_release": True}).raise_for_status()
    for pid, name, gs in [
        ("sch_admin", "Credit Admin", ["sch-res", "sch-cr"]),
        ("sch_member", "Credit Analyst", ["sch-res", "sch-cr"]),
        ("sch_other", "Equities User", ["sch-res", "sch-eq"]),
    ]:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": "public", "groups": gs},
        ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "division_id": "sch_credit",
            "display_name": "Scheduler Credit",
            "group_ids": ["sch-res", "sch-cr"],
            "enabled_tools": ["store1.*", "docs.*", "actions.email_send"],
            "max_concurrent_tasks_per_room": 3,
        },
    ).raise_for_status()
    s.post(
        "/v1/roles", json={"principal_id": "sch_admin", "role": "division_admin", "scope_id": "sch_credit"}
    ).raise_for_status()
    s.post(
        "/v1/divisions/sch_credit/spaces",
        json={
            "actor": "sch_admin",
            "name": "Credit Briefings",
            "admission": [["sch-cr"]],
            "space_id": "sch_credit-div",
        },
    ).raise_for_status()
    s.post(
        "/v1/spaces/sch_credit-div/members", json={"principal_id": "sch_member", "added_by": "sch_member"}
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 1, "tools": ["store1.*", "docs.*", "actions.email_send"]},
    ).raise_for_status()
    return {
        "cr": p.post("/v1/labels:intern", json={"all_of": ["sch-cr"]}).json()["label_id"],
        "res": p.post("/v1/labels:intern", json={"any_of": ["sch-res"]}).json()["label_id"],
    }


def test_scheduled_brief_uses_readonly_service_principal_and_diffs_runs(apps, sched_world):
    s, b = apps["session"], apps["broker"]

    # Creating an enabled schedule without a cron expression is rejected (400).
    assert (
        s.post(
            "/v1/playbooks",
            json={
                "actor": "sch_admin",
                "division_id": "sch_credit",
                "space_id": "sch_credit-div",
                "slug": "no-cron",
                "name": "No Cron",
                "prompt_template": "Check credit",
                "schedule_enabled": True,
            },
        ).status_code
        == 400
    )

    # Create scheduled brief (initially paused -> trigger skips cleanly!).
    pb = s.post(
        "/v1/playbooks",
        json={
            "actor": "sch_admin",
            "division_id": "sch_credit",
            "space_id": "sch_credit-div",
            "slug": "daily-credit",
            "name": "Daily Credit Brief",
            "prompt_template": "Summarize daily credit exposures for {input}",
            "schedule_cron": "0 7 * * 1-5",
            "schedule_timezone": "America/New_York",
            "schedule_enabled": False,
            "diff_threshold_pct": 5.0,
        },
    ).json()
    pb_id = pb["playbook_id"]

    skipped = s.post(f"/v1/playbooks/{pb_id}/trigger", json={"trigger_kind": "scheduled"}).json()
    assert skipped["skipped"] is True

    # Enable schedule -> trigger #1 (baseline) runs as read-only per-space svc:space:sch_credit-div!
    s.patch(f"/v1/playbooks/{pb_id}/schedule", json={"actor": "sch_admin", "schedule_enabled": True}).raise_for_status()
    # A full room is a reason to come back, not to leave out this brief: the same key works once there is a place.
    fired = {"trigger_kind": "scheduled", "idempotency_key": "wf-idem-1"}
    s.patch("/v1/divisions/sch_credit", json={"actor": "sch_admin", "max_concurrent_tasks_per_room": 1}).raise_for_status()
    other = s.post("/v1/tasks", json={"space_id": "sch_credit-div", "requested_by": "sch_member", "agent_role": "lead"}).json()["task_id"]
    full = s.post(f"/v1/playbooks/{pb_id}/trigger", json=fired).json()
    assert (full["skipped"], full["busy"]) == (True, True) and "busy" not in skipped
    s.post(f"/v1/tasks/{other}/status", json={"status": "cancelled"}).raise_for_status()
    s.patch("/v1/divisions/sch_credit", json={"actor": "sch_admin", "max_concurrent_tasks_per_room": 3}).raise_for_status()
    tr1 = s.post(
        f"/v1/playbooks/{pb_id}/trigger",
        json={"trigger_kind": "scheduled", "idempotency_key": "wf-idem-1"},
    ).json()
    assert tr1["skipped"] is False and tr1["run_id"].startswith("pbr_")
    t1 = tr1["task_id"]
    # The agent is told that nobody is there, so that it lists what it assumed instead of asking.
    told = s.get(f"/v1/tasks/{t1}").json()
    assert (told["unattended"], told["can_ask"]) == (True, False)

    # C2: Re-calling trigger with same idempotency_key returns exact same run_id & task_id (no duplicate task)!
    tr1_dup = s.post(
        f"/v1/playbooks/{pb_id}/trigger",
        json={"trigger_kind": "scheduled", "idempotency_key": "wf-idem-1"},
    ).json()
    assert tr1_dup["run_id"] == tr1["run_id"] and tr1_dup["task_id"] == t1

    # Security invariants on the non-human scheduler principal (C3, M5):
    # 1. Not listed in /v1/principals or /scim/v2/Users, cannot be tampered via SCIM/principals/tasks/wall-crossings!
    svc_id = "svc:space:sch_credit-div"
    assert all(p["principal_id"] != svc_id for p in s.get("/v1/principals", params={"q": "svc"}).json())
    assert all(r["id"] != svc_id for r in s.get("/scim/v2/Users").json()["Resources"])
    assert s.patch(f"/scim/v2/Users/{svc_id}", json={"Operations": [{"op": "replace", "path": "active", "value": False}]}).status_code == 403
    assert s.post("/v1/principals", json={"principal_id": svc_id, "display_name": "Pwn", "can_act": True, "is_compliance": True}).status_code == 403
    assert s.post("/v1/tasks", json={"space_id": "sch_credit-div", "requested_by": svc_id, "agent_role": "lead"}).status_code == 403
    assert svc_id not in s.get("/v1/spaces/sch_credit-div").json()["members"]
    priv = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Priv", "created_by": "sch_admin", "members": []}
    ).json()
    assert s.post(f"/v1/spaces/{priv['space_id']}/members", json={"principal_id": svc_id, "added_by": "sch_admin"}).status_code == 403
    assert s.post("/v1/roles", json={"principal_id": svc_id, "role": "platform_admin", "scope_id": "*"}).status_code == 400
    # 2. Cedar mathematically blocks actions.email_send (can_act=false) while allowing store1.search!
    assert b.post("/v1/task-tokens", json={"task_id": t1, "tool": "store1.search"}).status_code == 200
    assert b.post("/v1/task-tokens", json={"task_id": t1, "tool": "actions.email_send"}).status_code == 403
    # 3. C5: check_tool_approval returns 'blocked' (never creates a pending approval!) for svc:space:* even under active approval_policy!
    pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "sch_admin",
            "name": "Credit actions gate",
            "owner_tier": "division",
            "division_id": "sch_credit",
            "tool_pattern": "actions.*",
            "stages": [{"role": "requester"}],
            "enabled": True,
        },
    ).json()
    try:
        gate = s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": t1, "tool": "actions.email_send", "args": {"to": ["sch_member"], "subject": "x", "body": "y"}},
        ).json()
        assert gate["status"] == "blocked"
    finally:
        s.patch(f"/v1/approval-policies/{pol['policy_id']}", json={"actor": "sch_admin", "enabled": False})

    # Record reads & deliver Run #1 (baseline) -> material_change=True, stamped on message, escalated to member Inbox!
    s.post(
        f"/v1/tasks/{t1}/reads",
        json={"server": "store1", "items": [{"label_id": sched_world["cr"], "object_ref": "exp-nw"}]},
    ).raise_for_status()
    del1 = s.post(
        f"/v1/tasks/{t1}/deliver",
        json={"body": {"text": "- Northwind exposure: $15m (exp-nw)"}},
    ).json()
    assert del1["material_change"] is True and del1["playbook_run_id"] == tr1["run_id"]

    inbox1 = s.get("/v1/inbox", params={"principal_id": "sch_member"}).json()
    assert any(a["run_id"] == tr1["run_id"] for a in inbox1["alerts"])
    # Cross-division outsider cannot view playbook run history or receive alerts!
    assert s.get(f"/v1/playbooks/{pb_id}/runs", params={"viewer": "sch_other"}).status_code == 404
    assert all(a["run_id"] != tr1["run_id"] for a in s.get("/v1/inbox", params={"principal_id": "sch_other"}).json()["alerts"])

    # Run #2: identical findings -> material_change=False (no new Inbox alert!).
    tr2 = s.post(f"/v1/playbooks/{pb_id}/trigger", json={"trigger_kind": "scheduled"}).json()
    t2 = tr2["task_id"]
    s.post(
        f"/v1/tasks/{t2}/reads",
        json={"server": "store1", "items": [{"label_id": sched_world["cr"], "object_ref": "exp-nw"}]},
    ).raise_for_status()
    del2 = s.post(
        f"/v1/tasks/{t2}/deliver",
        json={"body": {"text": "- Northwind exposure: $15m (exp-nw)"}},
    ).json()
    assert del2["material_change"] is False
    inbox2 = s.get("/v1/inbox", params={"principal_id": "sch_member"}).json()
    assert all(a["run_id"] != tr2["run_id"] for a in inbox2["alerts"])

    # Run #3: exposure jumps $15m -> $25m (+66.7%) -> material_change=True, escalated to Inbox!
    tr3 = s.post(f"/v1/playbooks/{pb_id}/trigger", json={"trigger_kind": "scheduled"}).json()
    t3 = tr3["task_id"]
    s.post(
        f"/v1/tasks/{t3}/reads",
        json={"server": "store1", "items": [{"label_id": sched_world["cr"], "object_ref": "exp-nw"}]},
    ).raise_for_status()
    del3 = s.post(
        f"/v1/tasks/{t3}/deliver",
        json={"body": {"text": "- Northwind exposure: $25m (exp-nw)\n- New watch item (doc-alert)"}},
    ).json()
    assert del3["material_change"] is True
    runs = s.get(f"/v1/playbooks/{pb_id}/runs", params={"viewer": "sch_member"}).json()
    assert len(runs) == 3
    latest_run = runs[0]
    assert latest_run["run_id"] == tr3["run_id"]
    assert latest_run["previous_run_id"] == tr2["run_id"]
    assert latest_run["diff_summary"]["numeric_deltas"]
    assert "doc-alert" in latest_run["diff_summary"]["added_items"]
    inbox3 = s.get("/v1/inbox", params={"principal_id": "sch_member"}).json()
    assert any(a["run_id"] == tr3["run_id"] for a in inbox3["alerts"])

    # H2: Failed delivery marks playbook_run as 'failed' without computing a diff or firing false Inbox alerts!
    tr_fail = s.post(f"/v1/playbooks/{pb_id}/trigger", json={"trigger_kind": "scheduled"}).json()
    del_fail = s.post(
        f"/v1/tasks/{tr_fail['task_id']}/deliver",
        json={"body": {"text": "I couldn't finish this: timeout."}, "failed": True},
    ).json()
    assert del_fail["material_change"] is False
    fail_run = s.get(f"/v1/playbook-runs/{tr_fail['run_id']}", params={"viewer": "sch_member"}).json()
    assert fail_run["status"] == "failed"
    assert all(a["run_id"] != tr_fail["run_id"] for a in s.get("/v1/inbox", params={"principal_id": "sch_member"}).json()["alerts"])

    # H5: Cancelling a task via epoch revocation automatically finalizes running playbook_run via DB trigger!
    tr_canc = s.post(f"/v1/playbooks/{pb_id}/trigger", json={"trigger_kind": "scheduled"}).json()
    s.patch(
        "/v1/divisions/sch_credit",
        json={"actor": "sch_admin", "label_mode": "strict"},
    ).raise_for_status()
    canc_run = s.get(f"/v1/playbook-runs/{tr_canc['run_id']}", params={"viewer": "sch_member"}).json()
    assert canc_run["status"] == "cancelled"

    # C1 + H1: Personal/private run isolation & pre-join private-room Inbox alert protection!
    s.post(
        "/v1/principals",
        json={"principal_id": "sch_plat", "display_name": "Plat", "barrier": "public", "groups": ["sch-res"]},
    ).raise_for_status()
    s.post("/v1/roles", json={"principal_id": "sch_plat", "role": "platform_admin", "scope_id": "*"}).raise_for_status()
    # Non-member platform_admin cannot read sch_credit-div runs (zero god-mode)!
    assert s.get(f"/v1/playbooks/{pb_id}/runs", params={"viewer": "sch_plat"}).json() == []
    # Manual run of division playbook cannot override space_id to personal workspace!
    assert (
        s.post(
            f"/v1/playbooks/{pb_id}/trigger",
            json={"trigger_kind": "manual", "triggered_by": "sch_member", "space_id": "personal_sch_member"},
        ).status_code
        == 403
    )
    # Firmwide playbook run in a private room at epoch 1 is NEVER visible in runs or Inbox to a member joining at epoch 2!
    firm_pb = s.post(
        "/v1/playbooks",
        json={
            "actor": "sch_plat",
            "slug": "firm-check",
            "name": "Firm Check",
            "prompt_template": "Check {input}",
        },
    ).json()
    priv_room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Private Deal", "created_by": "sch_admin", "members": []},
    ).json()["space_id"]
    tr_priv = s.post(
        f"/v1/playbooks/{firm_pb['playbook_id']}/trigger",
        json={"trigger_kind": "manual", "triggered_by": "sch_admin", "space_id": priv_room},
    ).json()
    s.post(
        f"/v1/tasks/{tr_priv['task_id']}/deliver",
        json={"body": {"text": "- Confidential memo finding: $99m (priv-memo)"}},
    ).raise_for_status()
    # sch_member joins priv_room in epoch 2 -> cannot see epoch 1 run in /runs OR in /v1/inbox alerts!
    s.post(f"/v1/spaces/{priv_room}/members", json={"principal_id": "sch_member", "added_by": "sch_admin"}).raise_for_status()
    assert all(
        r["run_id"] != tr_priv["run_id"]
        for r in s.get(f"/v1/playbooks/{firm_pb['playbook_id']}/runs", params={"viewer": "sch_member"}).json()
    )
    assert all(
        a["run_id"] != tr_priv["run_id"]
        for a in s.get("/v1/inbox", params={"principal_id": "sch_member"}).json()["alerts"]
    )
    # Also superseded playbook version cannot toggle schedule (409)!
    pb_v2 = s.post(
        "/v1/playbooks",
        json={
            "actor": "sch_admin",
            "division_id": "sch_credit",
            "space_id": "sch_credit-div",
            "slug": "daily-credit",
            "name": "Daily Credit Brief v2",
            "prompt_template": "Summarize v2 {input}",
            "schedule_cron": "0 8 * * 1-5",
            "schedule_enabled": True,
        },
    ).json()
    assert pb_v2["version"] == 2
    assert (
        s.patch(f"/v1/playbooks/{pb_id}/schedule", json={"actor": "sch_admin", "schedule_enabled": False}).status_code
        == 409
    )
