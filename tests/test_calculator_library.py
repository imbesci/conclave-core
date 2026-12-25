"""Comprehensive tests for the governed Calculator Library, 3-flag hierarchy, zero-god-mode privacy,
Layer 2 opt-in agent discovery, Scope x Room isolation, scenarios.list / scenarios.run, and Layer 3
Temporal promotion approvals (immutable snapshots, golden test cases, DLP, and Separation of Duties)."""

from __future__ import annotations

import math
import os

import psycopg
import pytest
from psycopg.rows import dict_row

P = "cl_"


def _sql(q: str, *args):
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        cur = conn.execute(q, args)
        return cur.fetchall() if cur.description else None


def _fund_doc(title: str = "Fund IV Net Return", carry: float = 20.0, fee: float = 1.5) -> dict:
    return {
        "title": title,
        "description": "Group-specific net LP return waterfall",
        "inputs": [
            {"name": "gross_return", "label": "Gross return", "type": "percent", "default": 15.0, "min": -20, "max": 50},
            {"name": "mgmt_fee", "label": "Management fee", "type": "percent", "default": fee, "min": 0, "max": 5},
            {"name": "hurdle", "label": "Hurdle", "type": "percent", "default": 8.0, "min": 0, "max": 15},
            {"name": "carry_rate", "label": "Carry rate", "type": "percent", "default": carry, "min": 0, "max": 30},
        ],
        "formulas": [
            {"name": "after_fee", "label": "After fee", "formula": "gross_return - mgmt_fee", "format": "percent", "decimals": 2},
            {"name": "carry_drag", "label": "Carry drag", "formula": "max(after_fee - hurdle, 0) * carry_rate", "format": "percent", "decimals": 2},
            {"name": "net_return", "label": "Net LP return", "formula": "after_fee - carry_drag", "format": "percent", "decimals": 2},
        ],
        "outputs": [
            {"name": "net_return", "label": "Net LP return", "format": "percent", "decimals": 2, "good": ">= 10", "bad": "< 6", "headline": True},
            {"name": "carry_drag", "label": "Carry drag", "format": "percent", "decimals": 2},
        ],
    }


@pytest.fixture(scope="module")
def env(apps):
    s = apps["session"]
    for g in ("credit", "wealth", "quant"):
        s.post("/v1/groups", json={"group_id": P + g, "display_name": g.title()}).raise_for_status()
    for who, groups in (
        ("ana", ["credit", "quant"]),
        ("ben", ["credit"]),
        ("cara", ["wealth"]),
        ("divadmin", ["credit"]),
        ("plat", ["credit"]),
        ("comp", ["credit"]),
    ):
        s.post(
            "/v1/principals",
            json={"principal_id": P + who, "display_name": who.title(), "groups": [P + g for g in groups]},
        ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "actor": "system",
            "division_id": P + "credit",
            "display_name": "Credit",
            "group_ids": [P + "credit"],
            "max_concurrent_tasks_per_room": 20,
        },
    ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={"actor": "system", "division_id": P + "wealth", "display_name": "Wealth", "group_ids": [P + "wealth"]},
    ).raise_for_status()
    s.post("/v1/roles", json={"principal_id": P + "divadmin", "role": "division_admin", "scope_id": P + "credit"}).raise_for_status()
    s.post("/v1/roles", json={"principal_id": P + "plat", "role": "platform_admin", "scope_id": "*"}).raise_for_status()
    s.post("/v1/roles", json={"principal_id": P + "comp", "role": "compliance_admin", "scope_id": "*"}).raise_for_status()

    s.post(
        "/v1/agent-definitions",
        json={
            "role": "cl_lead",
            "version": 1,
            "tools": [
                "room_files.search",
                "room_files.read",
                "scenarios.list",
                "scenarios.run",
                "scenarios.create",
                "scenarios.read",
                "scenarios.update",
            ],
            "model": "m",
            "description": "d",
        },
    ).raise_for_status()

    # Intern division labels before creating spaces so initial epochs permit them
    for g in ("credit", "wealth", "quant"):
        apps["policy"].post("/v1/labels:intern", json={"all_of": [P + g], "any_of": []}).raise_for_status()

    # Personal spaces for ana and ben
    ana_personal = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "Ana Personal", "created_by": P + "ana", "members": []},
    ).json()["space_id"]
    # Credit division space
    credit_space = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "Credit Desk",
            "division_id": P + "credit",
            "admission": [[P + "credit"]],
            "created_by": P + "ana",
            "members": [P + "ana", P + "ben"],
        },
    ).json()["space_id"]
    # Private room with ana + ben (both in credit)
    priv_credit = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Credit Deal Private", "created_by": P + "ana", "members": [P + "ana", P + "ben"]},
    ).json()["space_id"]
    # Private room with ana (credit) + cara (wealth)
    priv_mixed = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Cross-Div Private", "created_by": P + "ana", "members": [P + "ana", P + "cara"]},
    ).json()["space_id"]

    yield {
        "s": s,
        "ana_personal": ana_personal,
        "credit_space": credit_space,
        "priv_credit": priv_credit,
        "priv_mixed": priv_mixed,
    }
    _sql("delete from feature_change_request")
    _sql("delete from feature_flag_rule")
    _sql(
        """update feature_flag
           set default_enabled = true, kill_switched = false, kill_reason = '', killed_by = null, killed_at = null"""
    )


def _new_task(s, space_id: str, requester: str) -> str:
    r = s.post(
        "/v1/tasks",
        json={"space_id": space_id, "requested_by": requester, "agent_role": "cl_lead"},
    )
    assert r.status_code == 200, r.text
    return r.json()["task_id"]


def test_layer1_personal_default_zero_god_mode_and_layer2_toggle(env):
    s = env["s"]

    # 1. Create a personal calculator from scratch
    created = s.post(
        "/v1/calculators",
        json={
            "actor": P + "ana",
            "slug": "fund-iv-waterfall",
            "document": _fund_doc(),
            "when_to_use": "Use whenever computing Fund IV net LP returns or carry drag.",
            "category": "Funds",
            "tags": ["funds", "carry"],
            "test_cases": [
                {
                    "name": "Base 15% gross",
                    "inputs": {"gross_return": 15.0},
                    # after_fee = 13.5%, carry = (13.5 - 8) * 0.2 = 1.1%, net = 12.4%
                    "expect": {"net_return": {"value": 12.4, "tolerance": 0.01}},
                }
            ],
        },
    )
    assert created.status_code == 201, created.text
    calc = created.json()
    cid = calc["calc_id"]
    assert calc["scope"] == "personal"
    assert calc["owner_id"] == P + "ana"
    assert calc["agent_discoverable"] is False
    assert calc["test_results"]["all_passed"] is True
    assert calc["test_results"]["passed"] == 1

    # 2. Zero-god-mode: neither another user, platform_admin, nor compliance_admin can read/patch/delete/promote it!
    for intruder in (P + "ben", P + "plat", P + "comp", P + "divadmin"):
        assert s.get(f"/v1/calculators/{cid}", params={"viewer": intruder}).status_code == 404
        assert s.patch(f"/v1/calculators/{cid}", json={"actor": intruder, "title": "Hacked"}).status_code == 404
        assert s.delete(f"/v1/calculators/{cid}", params={"actor": intruder}).status_code == 404
        listed = s.get("/v1/calculators", params={"viewer": intruder}).json()["calculators"]
        assert all(c["calc_id"] != cid for c in listed)

    # 3. Layer 2: Before flipping agent_discoverable=True, even Ana's own personal agent cannot discover or run it!
    t_personal = _new_task(s, env["ana_personal"], P + "ana")
    cat = s.get(f"/v1/tasks/{t_personal}/calculators").json()
    assert all(c.get("slug") != "fund-iv-waterfall" for c in cat)
    run_hidden = s.post(f"/v1/tasks/{t_personal}/scenarios/run", json={"slug": "fund-iv-waterfall"})
    assert run_hidden.status_code == 404

    # 4. Ana flips agent_discoverable=True on her personal calculator
    patched = s.patch(f"/v1/calculators/{cid}", json={"actor": P + "ana", "agent_discoverable": True})
    assert patched.status_code == 200
    assert patched.json()["agent_discoverable"] is True

    # Now discoverable in Ana's personal chat!
    cat2 = s.get(f"/v1/tasks/{t_personal}/calculators").json()
    assert any(c.get("slug") == "fund-iv-waterfall" and c["scope"] == "personal" for c in cat2)

    # Single + batch run via scenarios.run
    run_ok = s.post(
        f"/v1/tasks/{t_personal}/scenarios/run",
        json={
            "slug": "fund-iv-waterfall",
            "inputs": {"gross_return": 20.0},
            "include_working": True,
        },
    )
    assert run_ok.status_code == 200, run_ok.text
    rj = run_ok.json()
    # after_fee=18.5%, carry=(18.5-8)*0.2=2.1%, net=16.4%
    net_res = next(x for x in rj["results"] if x["name"] == "net_return")
    assert math.isclose(net_res["value"], 0.164, rel_tol=1e-6)
    assert net_res["text"] == "16.40%"
    assert len(rj["working"]) == 3

    batch_ok = s.post(
        f"/v1/tasks/{t_personal}/scenarios/run",
        json={
            "slug": "fund-iv-waterfall",
            "batch": [
                {"label": "Downside", "inputs": {"gross_return": 6.0}},
                {"label": "Upside", "inputs": {"gross_return": 25.0}},
            ],
        },
    )
    assert batch_ok.status_code == 200
    brows = batch_ok.json()["batch_results"]
    assert len(brows) == 2
    assert brows[0]["label"] == "Downside"
    assert brows[1]["label"] == "Upside"

    # 5. Zero-leakage: Ana's PERSONAL calculator is NEVER discoverable in a shared division space or private room!
    for shared_space in (env["credit_space"], env["priv_credit"]):
        t_shared = _new_task(s, shared_space, P + "ana")
        cat_shared = s.get(f"/v1/tasks/{t_shared}/calculators").json()
        assert all(c.get("slug") != "fund-iv-waterfall" for c in cat_shared)
        assert s.post(f"/v1/tasks/{t_shared}/scenarios/run", json={"slug": "fund-iv-waterfall"}).status_code == 404


def test_layer3_promotion_workflow_snapshot_immutability_sod_and_private_room_intersection(env):
    s = env["s"]

    # Create a personal calculator with a failing test case first -> promotion rejected!
    bad = s.post(
        "/v1/calculators",
        json={
            "actor": P + "ana",
            "slug": "credit-ebitda-adj",
            "document": _fund_doc("Credit Adjusted Return", carry=20.0),
            "test_cases": [
                {"name": "Wrong expected", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 99.0}}}
            ],
        },
    ).json()
    cid = bad["calc_id"]
    assert bad["test_results"]["all_passed"] is False
    fail_promo = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "division",
            "target_division_id": P + "credit",
            "target_slug": "credit-ebitda-adj",
            "desired_agent_discoverable": True,
            "rationale": "Standard credit return formula",
        },
    )
    assert fail_promo.status_code == 422

    # Fix test case on v2 so all golden tests pass
    v2 = s.post(
        f"/v1/calculators/{cid}/versions",
        json={
            "actor": P + "ana",
            "document": _fund_doc("Credit Adjusted Return", carry=20.0),
            "test_cases": [
                {"name": "Base 15%", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 12.4, "tolerance": 0.01}}}
            ],
            "change_note": "Fix benchmark expectation",
        },
    )
    assert v2.status_code == 201
    assert v2.json()["test_results"]["all_passed"] is True

    # Submit promotion to Credit division (Layer 3)
    promo_r = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "division",
            "target_division_id": P + "credit",
            "target_slug": "credit-ebitda-adj",
            "desired_agent_discoverable": True,
            "when_to_use": "Use for Credit division adjusted fund return calculations.",
            "rationale": "Vetted by Credit quant desk",
        },
    )
    assert promo_r.status_code == 201, promo_r.text
    promo = promo_r.json()["request"]
    req_id = promo["request_id"]
    assert promo["status"] == "pending"
    snap_sha = promo["document_sha256"]

    # Mutate personal draft to v3 (carry=30%) AFTER submitting -> frozen snapshot MUST NOT change!
    s.post(
        f"/v1/calculators/{cid}/versions",
        json={
            "actor": P + "ana",
            "document": _fund_doc("Credit Adjusted Return MUTATED", carry=30.0),
            "test_cases": [],
            "change_note": "Experimental carry=30%",
        },
    ).raise_for_status()

    # Check Inbox visibility: divadmin sees it, ana (requester) and cara (wealth) do NOT!
    div_inbox = s.get("/v1/inbox", params={"principal_id": P + "divadmin"}).json()
    assert any(x["request_id"] == req_id for x in div_inbox["calculator_promotions"])
    ana_inbox = s.get("/v1/inbox", params={"principal_id": P + "ana"}).json()
    assert all(x["request_id"] != req_id for x in ana_inbox["calculator_promotions"])
    cara_inbox = s.get("/v1/inbox", params={"principal_id": P + "cara"}).json()
    assert all(x["request_id"] != req_id for x in cara_inbox["calculator_promotions"])

    # Separation of duties: requester cannot self-approve, unauthorized user cannot decide!
    assert s.post(f"/v1/calculator-promotions/{req_id}/decide", json={"principal_id": P + "ana", "allow": True}).status_code == 403
    assert s.post(f"/v1/calculator-promotions/{req_id}/decide", json={"principal_id": P + "cara", "allow": True}).status_code == 403

    # Bind workflow + notify internal callbacks work
    assert s.post(f"/v1/internal/calculator-promotions/{req_id}/bind-workflow", json={"workflow_id": f"conclave-calc-promo-{req_id}"}).status_code == 200
    assert s.post(f"/v1/internal/calculator-promotions/{req_id}/notify", json={"reminder": False}).status_code == 200

    # Divadmin approves -> publishes immutable v2 snapshot (carry=20%, NOT v3 carry=30%)!
    dec = s.post(
        f"/v1/calculator-promotions/{req_id}/decide",
        json={"principal_id": P + "divadmin", "allow": True, "reason": "Verified against desk spreadsheet"},
    )
    assert dec.status_code == 200, dec.text
    assert dec.json()["applied"] is True
    published_id = dec.json()["request"]["applied_calc_id"]
    published = s.get(f"/v1/calculators/{published_id}", params={"viewer": P + "ben"}).json()
    assert published["scope"] == "division"
    assert published["division_id"] == P + "credit"
    assert published["agent_discoverable"] is True
    assert published["document_sha256"] == snap_sha
    assert next(i["default"] for i in published["document"]["inputs"] if i["name"] == "carry_rate") == 20

    # Idempotent internal apply returns already-applied cleanly
    assert s.post(f"/v1/internal/calculator-promotions/{req_id}/apply", json={}).status_code == 200

    # Now Ben's agent in Credit division space AND in credit-only private room discovers & runs it!
    t_credit = _new_task(s, env["credit_space"], P + "ben")
    assert any(c.get("slug") == "credit-ebitda-adj" for c in s.get(f"/v1/tasks/{t_credit}/calculators").json())
    run_div = s.post(f"/v1/tasks/{t_credit}/scenarios/run", json={"slug": "credit-ebitda-adj"})
    assert run_div.status_code == 200
    assert next(x["text"] for x in run_div.json()["results"] if x["name"] == "net_return") == "12.40%"

    # Credit-only private room (ana + ben both in credit): discoverable!
    t_priv_ok = _new_task(s, env["priv_credit"], P + "ana")
    assert any(c.get("slug") == "credit-ebitda-adj" for c in s.get(f"/v1/tasks/{t_priv_ok}/calculators").json())

    # Mixed private room (ana in credit + cara in wealth): NOT discoverable (intersection safety)!
    t_priv_mix = _new_task(s, env["priv_mixed"], P + "ana")
    assert all(c.get("slug") != "credit-ebitda-adj" for c in s.get(f"/v1/tasks/{t_priv_mix}/calculators").json())
    assert s.post(f"/v1/tasks/{t_priv_mix}/scenarios/run", json={"slug": "credit-ebitda-adj"}).status_code == 404

    # Post-promotion discovery governance:
    # - Turning OFF directly is instant for division admin
    off = s.patch(f"/v1/calculators/{published_id}", json={"actor": P + "divadmin", "agent_discoverable": False})
    assert off.status_code == 200
    assert off.json()["agent_discoverable"] is False
    # - Turning ON directly is refused (409) — must go through approval!
    on_direct = s.patch(f"/v1/calculators/{published_id}", json={"actor": P + "divadmin", "agent_discoverable": True})
    assert on_direct.status_code == 409

    # Multi-stage Global promotion (platform_admin -> compliance_admin) enforces 2-stage SoD + golden test requirement (M5)!
    # First: v3 had test_cases=[] -> M5 rejects global promotion without at least 1 passing golden test!
    assert (
        s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": P + "ana",
                "target_scope": "global",
                "target_slug": "firm-standard-return",
                "desired_agent_discoverable": True,
                "rationale": "Promote firm-wide",
            },
        ).status_code
        == 422
    )
    # Add a passing golden test case on v4 (carry=30% -> after_fee=13.5%, carry=1.65%, net=11.85%)
    s.post(
        f"/v1/calculators/{cid}/versions",
        json={
            "actor": P + "ana",
            "document": _fund_doc("Credit Adjusted Return Firm", carry=30.0),
            "test_cases": [
                {"name": "Firm 15%", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 11.85, "tolerance": 0.01}}}
            ],
            "change_note": "Add golden test for firm-wide promotion",
        },
    ).raise_for_status()

    g_promo = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "global",
            "target_slug": "firm-standard-return",
            "desired_agent_discoverable": True,
            "rationale": "Promote firm-wide",
        },
    ).json()["request"]
    g_id = g_promo["request_id"]
    assert len(g_promo["stages"]) == 2
    # Compliance cannot jump ahead of stage 1
    assert s.post(f"/v1/calculator-promotions/{g_id}/decide", json={"principal_id": P + "comp", "allow": True}).status_code == 403
    # Platform admin approves stage 1 -> advances to stage 2 (not applied yet!)
    st1 = s.post(f"/v1/calculator-promotions/{g_id}/decide", json={"principal_id": P + "plat", "allow": True})
    assert st1.status_code == 200
    assert st1.json()["applied"] is False
    assert st1.json()["request"]["current_stage"] == 1
    # Platform admin cannot approve stage 2 (SoD)
    assert s.post(f"/v1/calculator-promotions/{g_id}/decide", json={"principal_id": P + "plat", "allow": True}).status_code == 403
    # Compliance approves stage 2 -> applied!
    st2 = s.post(f"/v1/calculator-promotions/{g_id}/decide", json={"principal_id": P + "comp", "allow": True})
    assert st2.status_code == 200
    assert st2.json()["applied"] is True


def test_three_feature_flags_hierarchy_and_room_files_separation(env):
    s = env["s"]

    # Verify all 3 flags exist in effective map
    eff = s.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff["calculators"] is True
    assert eff["calculators.agents"] is True
    assert eff["calculators.user_authoring"] is True

    # Create a room calculator and verify room-files excludes kind='scenario' while tasks/calculators includes it!
    room_sc = s.post(
        f"/v1/spaces/{env['credit_space']}/scenarios",
        json={"created_by": P + "ana", "template_id": "rate-shock"},
    )
    assert room_sc.status_code == 201, room_sc.text
    room_sc_id = room_sc.json()["scenario_id"]

    t1 = _new_task(s, env["credit_space"], P + "ana")
    rf = s.get(f"/v1/tasks/{t1}/room-files").json()
    assert all(f["artifact_id"] != room_sc_id for f in rf)
    tc = s.get(f"/v1/tasks/{t1}/calculators").json()
    assert any(c.get("scenario_id") == room_sc_id for c in tc)

    # 1. Disable `calculators.agents` -> agents blocked from ALL scenarios.* tools & empty <available_calculators>,
    #    while humans can STILL author & instantiate calculators!
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.agents", "action": "disable", "reason": "Block agents"},
    ).raise_for_status()
    assert s.get(f"/v1/tasks/{t1}/calculators").json() == []
    assert s.post(f"/v1/tasks/{t1}/scenarios/list", json={}).status_code == 403
    assert s.post(f"/v1/tasks/{t1}/scenarios/run", json={"scenario_id": room_sc_id}).status_code == 403
    assert s.post(f"/v1/tasks/{t1}/scenarios", json={"document": _fund_doc()}).status_code == 403
    # Human authoring still works!
    human_ok = s.post("/v1/calculators", json={"actor": P + "ana", "slug": "while-agents-off", "document": _fund_doc()})
    assert human_ok.status_code == 201

    # Re-enable `calculators.agents`
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.agents", "action": "enable", "reason": "Re-enable"},
    ).raise_for_status()

    # 2. Disable `calculators.user_authoring` -> humans CANNOT create custom calculators or edit formulas,
    #    but CAN still instantiate approved library calculators and save slider defaults/cases!
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.user_authoring", "action": "disable", "reason": "Read-only templates"},
    ).raise_for_status()
    assert s.post("/v1/calculators", json={"actor": P + "ana", "document": _fund_doc()}).status_code == 403
    assert s.post(f"/v1/spaces/{env['credit_space']}/scenarios", json={"created_by": P + "ana", "document": _fund_doc()}).status_code == 403
    assert s.post(f"/v1/scenarios/{room_sc_id}/versions", json={"saved_by": P + "ana", "document": _fund_doc()}).status_code == 403
    # Still allowed: instantiate built-in library template + adjust defaults/cases!
    inst = s.post(
        "/v1/calculators/clc_builtin_rate-shock/instantiate",
        json={"actor": P + "ana", "space_id": env["credit_space"]},
    )
    assert inst.status_code == 201
    save_case = s.post(
        f"/v1/scenarios/{room_sc_id}/versions",
        json={"saved_by": P + "ana", "defaults": {"rate_shock": 100}},
    )
    assert save_case.status_code == 201

    # 3. Kill parent `calculators` -> cascades OFF to both child flags!
    s.post(
        "/v1/features/calculators/kill",
        json={"actor": P + "plat", "killed": True, "reason": "Emergency stop"},
    ).raise_for_status()
    eff_killed = s.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff_killed["calculators"] is False
    assert eff_killed["calculators.agents"] is False
    assert eff_killed["calculators.user_authoring"] is False
    # Core directly refuses human routes when master flag is killed (M8)!
    assert s.get("/v1/calculators", params={"viewer": P + "ana"}).status_code == 403
    assert s.get(f"/v1/scenarios/{room_sc_id}", params={"viewer": P + "ana"}).status_code == 403
    assert s.post("/v1/calculators/clc_builtin_rate-shock/instantiate", json={"actor": P + "ana", "space_id": env["credit_space"]}).status_code == 403

    # Restore all flags cleanly for subsequent tests!
    s.post("/v1/features/calculators/kill", json={"actor": P + "plat", "killed": False, "reason": "Restore"}).raise_for_status()
    s.post("/v1/feature-requests", json={"actor": P + "plat", "feature_key": "calculators.user_authoring", "action": "enable", "reason": "Restore"}).raise_for_status()


def test_fable_audit_security_regressions(env):
    """Regression suite covering Critical/High/Medium findings from the Claude Fable 5.2 audit."""
    s = env["s"]

    # --- M5: Huge tolerance (1e9) rejected with 422 ---
    bad_tol = s.post(
        "/v1/calculators",
        json={
            "actor": P + "ana",
            "slug": "bad-tol-calc",
            "document": _fund_doc("Bad Tol"),
            "test_cases": [
                {"name": "Vacuous", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 12.4, "tolerance": 1e9}}}
            ],
        },
    )
    assert bad_tol.status_code == 422

    # Create a clean personal calculator with passing golden test
    c_resp = s.post(
        "/v1/calculators",
        json={
            "actor": P + "ana",
            "slug": "audit-regression-calc",
            "document": _fund_doc("Audit Calc"),
            "when_to_use": "Use for audit regression tests.",
            "test_cases": [
                {"name": "Base 15%", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 12.4, "tolerance": 0.01}}}
            ],
        },
    )
    assert c_resp.status_code == 201, c_resp.text
    cid = c_resp.json()["calc_id"]

    # --- M5: Saving a new version without test_cases must NOT silently drop incompatible tests ---
    renamed_doc = _fund_doc("Renamed Output")
    renamed_doc["formulas"][-1]["name"] = "net_renamed"
    renamed_doc["outputs"][0]["name"] = "net_renamed"
    drop_try = s.post(
        f"/v1/calculators/{cid}/versions",
        json={"actor": P + "ana", "document": renamed_doc},
    )
    assert drop_try.status_code == 422

    # --- C1 + H2 + H5 + M4: Submit pending promotion ---
    p1 = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "division",
            "target_division_id": P + "credit",
            "target_slug": "audit-credit-calc",
            "desired_agent_discoverable": True,
            "rationale": "Audit test",
        },
    )
    assert p1.status_code == 201, p1.text
    req_id = p1.json()["request"]["request_id"]
    snap_sha = p1.json()["request"]["document_sha256"]

    # C1: Internal /apply on a PENDING request MUST be rejected with 409!
    apply_pending = s.post(f"/v1/internal/calculator-promotions/{req_id}/apply", json={})
    assert apply_pending.status_code == 409, apply_pending.text

    # M4: Duplicate pending promotion for same scope+slug MUST be rejected with 409!
    dup = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "division",
            "target_division_id": P + "credit",
            "target_slug": "audit-credit-calc",
            "desired_agent_discoverable": False,
        },
    )
    assert dup.status_code == 409

    # H2: Non-approver (platform admin / compliance admin who is not a Credit division approver) cannot view personal snapshot!
    # Also test cancel redacts document_snapshot to NULL while keeping document_sha256!
    assert s.post(f"/v1/calculator-promotions/{req_id}/cancel", json={"actor": P + "ana", "reason": "Test cancel"}).status_code == 200
    after_cancel = s.get(f"/v1/calculator-promotions/{req_id}", params={"viewer": P + "ana"}).json()
    assert after_cancel["status"] == "cancelled"
    assert after_cancel.get("document_snapshot") is None
    assert after_cancel["document_sha256"] == snap_sha
    # DB row itself has document_snapshot redacted to NULL
    db_row = _sql("select document_snapshot, test_cases_snapshot from calculator_promotion_request where request_id = %s", req_id)[0]
    assert db_row["document_snapshot"] is None
    assert db_row["test_cases_snapshot"] is None

    # --- H5: Re-submit and test reviewed_sha256 mismatch (409) vs match (200) ---
    p2 = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "division",
            "target_division_id": P + "credit",
            "target_slug": "audit-credit-calc",
            "desired_agent_discoverable": True,
            "rationale": "Audit test 2",
        },
    )
    assert p2.status_code == 201, p2.text
    req2_id = p2.json()["request"]["request_id"]
    req2_sha = p2.json()["request"]["document_sha256"]

    bad_sha_dec = s.post(
        f"/v1/calculator-promotions/{req2_id}/decide",
        json={"principal_id": P + "divadmin", "allow": True, "reviewed_sha256": "0" * 64},
    )
    assert bad_sha_dec.status_code == 409

    good_sha_dec = s.post(
        f"/v1/calculator-promotions/{req2_id}/decide",
        json={"principal_id": P + "divadmin", "allow": True, "reviewed_sha256": req2_sha},
    )
    assert good_sha_dec.status_code == 200, good_sha_dec.text
    credit_pub_id = good_sha_dec.json()["request"]["applied_calc_id"]

    # --- M1: Agent-facing metadata on discoverable shared calculator is frozen against direct PATCH ---
    assert (
        s.patch(
            f"/v1/calculators/{credit_pub_id}",
            json={"actor": P + "divadmin", "when_to_use": "INJECTED PROMPT"},
        ).status_code
        == 409
    )

    # --- H1: Cross-division target_calc_id MUST be rejected (404) so Wealth cannot read diff or overwrite Credit! ---
    cara_calc = s.post(
        "/v1/calculators",
        json={
            "actor": P + "cara",
            "slug": "cara-attack",
            "document": _fund_doc("Attacker Doc"),
            "test_cases": [
                {"name": "Base", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 12.4, "tolerance": 0.01}}}
            ],
        },
    ).json()["calc_id"]
    h1_attack = s.post(
        f"/v1/calculators/{cara_calc}/promotions",
        json={
            "actor": P + "cara",
            "target_scope": "division",
            "target_division_id": P + "wealth",
            "target_calc_id": credit_pub_id,
            "target_slug": "stolen",
        },
    )
    assert h1_attack.status_code == 404

    # --- M6: Zero-stage policy rejected (422) AND live policy flip cannot enable self-approval on pending request ---
    assert (
        s.put(
            "/v1/calculators/approval-policies/division",
            json={"actor": P + "plat", "division_id": P + "credit", "stages": []},
        ).status_code
        == 422
    )
    div_own = s.post(
        "/v1/calculators",
        json={
            "actor": P + "divadmin",
            "slug": "divadmin-self-test",
            "document": _fund_doc("Self Test"),
            "test_cases": [
                {"name": "Base", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 12.4, "tolerance": 0.01}}}
            ],
        },
    ).json()["calc_id"]
    self_req = s.post(
        f"/v1/calculators/{div_own}/promotions",
        json={
            "actor": P + "divadmin",
            "target_scope": "division",
            "target_division_id": P + "credit",
            "target_slug": "divadmin-self-test",
        },
    ).json()["request"]["request_id"]
    # Flip live policy to allow_self_approve=True AFTER request was created
    s.put(
        "/v1/calculators/approval-policies/division",
        json={
            "actor": P + "plat",
            "division_id": P + "credit",
            "stages": [{"kind": "permission", "id": "calculators.approve", "label": "Credit approver"}],
            "allow_self_approve": True,
        },
    ).raise_for_status()
    # Still blocked because allow_self_approve=False was snapshotted on the request!
    assert (
        s.post(
            f"/v1/calculator-promotions/{self_req}/decide",
            json={"principal_id": P + "divadmin", "allow": True},
        ).status_code
        == 403
    )
    # Reset division policy back to allow_self_approve=False
    s.put(
        "/v1/calculators/approval-policies/division",
        json={
            "actor": P + "plat",
            "division_id": P + "credit",
            "stages": [{"kind": "permission", "id": "calculators.approve", "label": "Credit approver"}],
            "allow_self_approve": False,
        },
    ).raise_for_status()

    # --- H3: scenarios.list records read_log entries for returned room calculators ---
    sc_room = s.post(
        f"/v1/spaces/{env['credit_space']}/scenarios",
        json={"created_by": P + "ana", "template_id": "rate-shock"},
    ).json()["scenario_id"]
    t_list = _new_task(s, env["credit_space"], P + "ana")
    list_r = s.post(f"/v1/tasks/{t_list}/scenarios/list", json={"include_room": True})
    assert list_r.status_code == 200
    reads = _sql("select object_ref, label_id from read_log where task_id = %s and server = 'scenarios'", t_list)
    assert any(r["object_ref"] == sc_room and r["label_id"] is not None for r in reads)

    # --- H4: Group calculator in a division space MUST NOT leak to members not in that group! ---
    # Update credit division to include cl_quant group (ana is in [credit, quant], ben is ONLY in [credit])
    _sql("update division set group_ids = %s where division_id = %s", [P + "credit", P + "quant"], P + "credit")
    q_calc = s.post(
        "/v1/calculators",
        json={
            "actor": P + "ana",
            "slug": "quant-alpha-model",
            "document": _fund_doc("Quant Alpha"),
            "test_cases": [
                {"name": "Base", "inputs": {"gross_return": 15.0}, "expect": {"net_return": {"value": 12.4, "tolerance": 0.01}}}
            ],
        },
    ).json()["calc_id"]
    q_promo = s.post(
        f"/v1/calculators/{q_calc}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "group",
            "target_group_id": P + "quant",
            "target_slug": "quant-alpha-model",
            "desired_agent_discoverable": True,
        },
    ).json()["request"]["request_id"]
    assert s.post(f"/v1/calculator-promotions/{q_promo}/decide", json={"principal_id": P + "plat", "allow": True}).status_code == 200
    # In credit_space (members: ana + ben), ben is NOT in cl_quant -> quant-alpha-model MUST NOT be discoverable!
    t_div_h4 = _new_task(s, env["credit_space"], P + "ana")
    assert all(c.get("slug") != "quant-alpha-model" for c in s.get(f"/v1/tasks/{t_div_h4}/calculators").json())
    assert s.post(f"/v1/tasks/{t_div_h4}/scenarios/run", json={"slug": "quant-alpha-model"}).status_code == 404
    # In Ana's personal space, it IS discoverable!
    t_ana_p = _new_task(s, env["ana_personal"], P + "ana")
    assert any(c.get("slug") == "quant-alpha-model" for c in s.get(f"/v1/tasks/{t_ana_p}/calculators").json())

    # --- M3: Copying a labelled room calculator preserves label_ids & blocks promoting it ---
    copied_room = s.post(
        "/v1/calculators",
        json={"actor": P + "ana", "from_scenario_id": sc_room, "slug": "copied-labelled-room"},
    )
    assert copied_room.status_code == 201, copied_room.text
    copied_cid = copied_room.json()["calc_id"]
    lbl_row = _sql("select label_ids from calculator_def where calc_id = %s", copied_cid)[0]
    assert len(lbl_row["label_ids"] or []) > 0
    assert (
        s.post(
            f"/v1/calculators/{copied_cid}/promotions",
            json={"actor": P + "ana", "target_scope": "global", "target_slug": "laundered-global"},
        ).status_code
        == 422
    )

    # --- M12: Private-room space promotion defaults to room_peer (ben approves ana's submission!) ---
    priv_promo = s.post(
        f"/v1/calculators/{cid}/promotions",
        json={
            "actor": P + "ana",
            "target_scope": "space",
            "target_space_id": env["priv_credit"],
            "target_slug": "deal-room-calc",
            "desired_agent_discoverable": True,
        },
    )
    assert priv_promo.status_code == 201, priv_promo.text
    pr_req = priv_promo.json()["request"]
    assert pr_req["stages"][0]["kind"] == "room_peer"
    assert s.post(f"/v1/calculator-promotions/{pr_req['request_id']}/decide", json={"principal_id": P + "ben", "allow": True}).status_code == 200

    # --- M2 + M8: With user_authoring OFF -> agent custom doc create blocked (403), personal instantiate blocked (403), personal hidden from agent ---
    s.patch(f"/v1/calculators/{cid}", json={"actor": P + "ana", "agent_discoverable": True}).raise_for_status()
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.user_authoring", "action": "disable", "reason": "Audit M2"},
    ).raise_for_status()
    t_m2 = _new_task(s, env["ana_personal"], P + "ana")
    assert s.post(f"/v1/tasks/{t_m2}/scenarios", json={"document": _fund_doc()}).status_code == 403
    assert s.post(f"/v1/calculators/{cid}/instantiate", json={"actor": P + "ana", "space_id": env["ana_personal"]}).status_code == 403
    assert all(c.get("slug") != "audit-regression-calc" for c in s.get(f"/v1/tasks/{t_m2}/calculators").json())
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.user_authoring", "action": "enable", "reason": "Restore"},
    ).raise_for_status()

    # --- M8: With calculators.agents OFF -> room_files.search & room_files.read exclude scenario artifacts ---
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.agents", "action": "disable", "reason": "Audit M8"},
    ).raise_for_status()
    t_m8 = _new_task(s, env["credit_space"], P + "ana")
    rf_search = s.post(f"/v1/tasks/{t_m8}/room-files/search", json={"query": ""}).json()["items"]
    assert all(it["artifact_id"] != sc_room for it in rf_search)
    assert s.post(f"/v1/tasks/{t_m8}/room-files/read", json={"artifact_id": sc_room}).status_code == 404
    s.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators.agents", "action": "enable", "reason": "Restore"},
    ).raise_for_status()

    # --- M13: Deleting source calculator preserves applied promotion record (ON DELETE SET NULL) ---
    _sql("delete from calculator_def where calc_id = %s", cid)
    kept = _sql("select request_id, source_calc_id, status from calculator_promotion_request where request_id = %s", req2_id)
    assert len(kept) == 1
    assert kept[0]["status"] == "applied"
    assert kept[0]["source_calc_id"] is None
