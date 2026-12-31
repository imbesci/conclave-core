"""Comprehensive tests for the governed Calculator Library, 3-flag hierarchy, zero-god-mode privacy,
Layer 2 opt-in agent discovery, Scope x Room isolation, scenarios.list / scenarios.run, and Layer 3
Temporal promotion approvals (immutable snapshots, golden test cases, DLP, and Separation of Duties)."""

from __future__ import annotations

import math

import pytest
from conftest import CoreFactory, ok

P = "cl_"


def _fund_doc(title: str = "Fund IV Net Return", carry: float = 20.0, fee: float = 1.5) -> dict:
    return {
        "title": title,
        "description": "Group-specific net LP return waterfall",
        "inputs": [
            {
                "name": "gross_return",
                "label": "Gross return",
                "type": "percent",
                "default": 15.0,
                "min": -20,
                "max": 50,
            },
            {
                "name": "mgmt_fee",
                "label": "Management fee",
                "type": "percent",
                "default": fee,
                "min": 0,
                "max": 5,
            },
            {"name": "hurdle", "label": "Hurdle", "type": "percent", "default": 8.0, "min": 0, "max": 15},
            {
                "name": "carry_rate",
                "label": "Carry rate",
                "type": "percent",
                "default": carry,
                "min": 0,
                "max": 30,
            },
        ],
        "formulas": [
            {
                "name": "after_fee",
                "label": "After fee",
                "formula": "gross_return - mgmt_fee",
                "format": "percent",
                "decimals": 2,
            },
            {
                "name": "carry_drag",
                "label": "Carry drag",
                "formula": "max(after_fee - hurdle, 0) * carry_rate",
                "format": "percent",
                "decimals": 2,
            },
            {
                "name": "net_return",
                "label": "Net LP return",
                "formula": "after_fee - carry_drag",
                "format": "percent",
                "decimals": 2,
            },
        ],
        "outputs": [
            {
                "name": "net_return",
                "label": "Net LP return",
                "format": "percent",
                "decimals": 2,
                "good": ">= 10",
                "bad": "< 6",
                "headline": True,
            },
            {"name": "carry_drag", "label": "Carry drag", "format": "percent", "decimals": 2},
        ],
    }


def _golden(expected: float = 12.4, name: str = "Base 15%", tolerance: float = 0.01) -> list[dict]:
    return [
        {
            "name": name,
            "inputs": {"gross_return": 15.0},
            "expect": {"net_return": {"value": expected, "tolerance": tolerance}},
        }
    ]


def _create_calc(s, actor: str, slug: str, doc: dict | None = None, **kw):
    return s.post(
        "/v1/calculators", json={"actor": P + actor, "slug": slug, "document": doc or _fund_doc(), **kw}
    )


def _promote(s, cid: str, actor: str, scope: str, slug: str, **kw):
    return s.post(
        f"/v1/calculators/{cid}/promotions",
        json={"actor": P + actor, "target_scope": scope, "target_slug": slug, **kw},
    )


def _decide(s, req_id: str, who: str, allow: bool = True, **kw):
    return s.post(
        f"/v1/calculator-promotions/{req_id}/decide", json={"principal_id": P + who, "allow": allow, **kw}
    )


def _set_flag(s, key: str, action: str, reason: str = "test") -> None:
    ok(
        s.post(
            "/v1/feature-requests",
            json={"actor": P + "plat", "feature_key": key, "action": action, "reason": reason},
        )
    )


def _set_div_policy(s, allow_self_approve: bool) -> None:
    ok(
        s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": P + "plat",
                "division_id": P + "credit",
                "stages": [{"kind": "permission", "id": "calculators.approve", "label": "Credit approver"}],
                "allow_self_approve": allow_self_approve,
            },
        )
    )


def _new_task(env: dict, space_id: str, requester: str) -> str:
    return env["f"].task(space_id, requester, role="cl_lead")["task_id"]


def _task_slugs(s, tid: str) -> set[str | None]:
    return {c.get("slug") for c in s.get(f"/v1/tasks/{tid}/calculators").json()}


@pytest.fixture(scope="module")
def env(apps, db_sql):
    f = CoreFactory(apps)
    s = f.s
    for g in ("credit", "wealth", "quant"):
        f.group(P + g, g.title(), raw=True)
        f.label([P + g])
    for who, groups in (
        ("ana", ["credit", "quant"]),
        ("boris", ["credit"]),
        ("cara", ["wealth"]),
        ("divadmin", ["credit"]),
        ("plat", ["credit"]),
        ("comp", ["credit"]),
    ):
        f.principal(P + who, f"CL {who.title()}", groups=[P + g for g in groups], raw=True)
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "credit",
                "display_name": "Credit",
                "group_ids": [P + "credit"],
                "max_concurrent_tasks_per_room": 20,
            },
        )
    )
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "wealth",
                "display_name": "Wealth",
                "group_ids": [P + "wealth"],
            },
        )
    )
    for who, role, scope in (
        ("divadmin", "division_admin", P + "credit"),
        ("plat", "platform_admin", "*"),
        ("comp", "compliance_admin", "*"),
    ):
        f.role(P + who, role, scope)
    ok(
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
        )
    )

    yield {
        "s": s,
        "f": f,
        "sql": db_sql,
        "ana_personal": f.space(P + "ana", name="Ana Personal", kind="personal"),
        "credit_space": f.space(
            P + "ana",
            [P + "boris"],
            name="Credit Desk",
            kind="division",
            division_id=P + "credit",
            admission=[[P + "credit"]],
        ),
        "priv_credit": f.space(P + "ana", [P + "boris"], name="Credit Deal Private"),
        "priv_mixed": f.space(P + "ana", [P + "cara"], name="Cross-Div Private"),
    }
    db_sql("delete from feature_change_request")
    db_sql("delete from feature_flag_rule")
    db_sql(
        "update feature_flag set default_enabled = true, kill_switched = false, kill_reason = '', killed_by = null, killed_at = null"
    )


def test_layer1_personal_default_zero_god_mode_and_layer2_toggle(env):
    s = env["s"]

    calc = ok(
        _create_calc(
            s,
            "ana",
            "fund-iv-waterfall",
            when_to_use="Use whenever computing Fund IV net LP returns or carry drag.",
            category="Funds",
            tags=["funds", "carry"],
            test_cases=_golden(12.4, "Base 15% gross"),
        ),
        201,
    )
    cid = calc["calc_id"]
    assert (calc["scope"], calc["owner_id"], calc["agent_discoverable"]) == ("personal", P + "ana", False)
    assert calc["test_results"]["all_passed"] is True and calc["test_results"]["passed"] == 1

    for intruder in (P + "boris", P + "plat", P + "comp", P + "divadmin"):
        assert s.get(f"/v1/calculators/{cid}", params={"viewer": intruder}).status_code == 404
        assert (
            s.patch(f"/v1/calculators/{cid}", json={"actor": intruder, "title": "Hacked"}).status_code == 404
        )
        assert s.delete(f"/v1/calculators/{cid}", params={"actor": intruder}).status_code == 404
        assert all(
            c["calc_id"] != cid
            for c in s.get("/v1/calculators", params={"viewer": intruder}).json()["calculators"]
        )

    t_personal = _new_task(env, env["ana_personal"], P + "ana")
    assert "fund-iv-waterfall" not in _task_slugs(s, t_personal)
    assert (
        s.post(f"/v1/tasks/{t_personal}/scenarios/run", json={"slug": "fund-iv-waterfall"}).status_code == 404
    )

    assert (
        ok(s.patch(f"/v1/calculators/{cid}", json={"actor": P + "ana", "agent_discoverable": True}), 200)[
            "agent_discoverable"
        ]
        is True
    )
    assert any(
        c.get("slug") == "fund-iv-waterfall" and c["scope"] == "personal"
        for c in s.get(f"/v1/tasks/{t_personal}/calculators").json()
    )

    rj = ok(
        s.post(
            f"/v1/tasks/{t_personal}/scenarios/run",
            json={"slug": "fund-iv-waterfall", "inputs": {"gross_return": 20.0}, "include_working": True},
        ),
        200,
    )
    net_res = next(x for x in rj["results"] if x["name"] == "net_return")
    assert (
        math.isclose(net_res["value"], 0.164, rel_tol=1e-6)
        and net_res["text"] == "16.40%"
        and len(rj["working"]) == 3
    )

    brows = ok(
        s.post(
            f"/v1/tasks/{t_personal}/scenarios/run",
            json={
                "slug": "fund-iv-waterfall",
                "batch": [
                    {"label": "Downside", "inputs": {"gross_return": 6.0}},
                    {"label": "Upside", "inputs": {"gross_return": 25.0}},
                ],
            },
        ),
        200,
    )["batch_results"]
    assert [r["label"] for r in brows] == ["Downside", "Upside"]

    for shared_space in (env["credit_space"], env["priv_credit"]):
        t_shared = _new_task(env, shared_space, P + "ana")
        assert "fund-iv-waterfall" not in _task_slugs(s, t_shared)
        assert (
            s.post(f"/v1/tasks/{t_shared}/scenarios/run", json={"slug": "fund-iv-waterfall"}).status_code
            == 404
        )


def test_layer3_promotion_workflow_snapshot_immutability_sod_and_private_room_intersection(env):
    s = env["s"]

    bad = _create_calc(
        s,
        "ana",
        "credit-ebitda-adj",
        _fund_doc("Credit Adjusted Return", carry=20.0),
        test_cases=[
            {
                "name": "Wrong expected",
                "inputs": {"gross_return": 15.0},
                "expect": {"net_return": {"value": 99.0}},
            }
        ],
    ).json()
    cid = bad["calc_id"]
    assert bad["test_results"]["all_passed"] is False
    assert (
        _promote(
            s,
            cid,
            "ana",
            "division",
            "credit-ebitda-adj",
            target_division_id=P + "credit",
            desired_agent_discoverable=True,
            rationale="Standard credit return formula",
        ).status_code
        == 422
    )

    v2 = ok(
        s.post(
            f"/v1/calculators/{cid}/versions",
            json={
                "actor": P + "ana",
                "document": _fund_doc("Credit Adjusted Return", carry=20.0),
                "test_cases": _golden(),
                "change_note": "Fix benchmark expectation",
            },
        ),
        201,
    )
    assert v2["test_results"]["all_passed"] is True

    promo = ok(
        _promote(
            s,
            cid,
            "ana",
            "division",
            "credit-ebitda-adj",
            target_division_id=P + "credit",
            desired_agent_discoverable=True,
            when_to_use="Use for Credit division adjusted fund return calculations.",
            rationale="Vetted by Credit quant desk",
        ),
        201,
    )["request"]
    req_id, snap_sha = promo["request_id"], promo["document_sha256"]
    assert promo["status"] == "pending"

    ok(
        s.post(
            f"/v1/calculators/{cid}/versions",
            json={
                "actor": P + "ana",
                "document": _fund_doc("Credit Adjusted Return MUTATED", carry=30.0),
                "test_cases": [],
                "change_note": "Experimental carry=30%",
            },
        )
    )

    assert any(
        x["request_id"] == req_id
        for x in s.get("/v1/inbox", params={"principal_id": P + "divadmin"}).json()["calculator_promotions"]
    )
    for who in ("ana", "cara"):
        assert all(
            x["request_id"] != req_id
            for x in s.get("/v1/inbox", params={"principal_id": P + who}).json()["calculator_promotions"]
        )
        assert _decide(s, req_id, who).status_code == 403

    assert (
        s.post(f"/v1/internal/calculator-promotions/{req_id}/notify", json={"reminder": False}).status_code
        == 200
    )

    dec = ok(_decide(s, req_id, "divadmin", reason="Verified against desk spreadsheet"), 200)
    assert dec["applied"] is True
    published_id = dec["request"]["applied_calc_id"]
    published = s.get(f"/v1/calculators/{published_id}", params={"viewer": P + "boris"}).json()
    assert (
        published["scope"],
        published["division_id"],
        published["agent_discoverable"],
        published["document_sha256"],
    ) == (
        "division",
        P + "credit",
        True,
        snap_sha,
    )
    assert next(i["default"] for i in published["document"]["inputs"] if i["name"] == "carry_rate") == 20
    assert s.post(f"/v1/internal/calculator-promotions/{req_id}/apply", json={}).status_code == 200

    t_credit = _new_task(env, env["credit_space"], P + "boris")
    assert "credit-ebitda-adj" in _task_slugs(s, t_credit)
    run_div = ok(s.post(f"/v1/tasks/{t_credit}/scenarios/run", json={"slug": "credit-ebitda-adj"}), 200)
    assert next(x["text"] for x in run_div["results"] if x["name"] == "net_return") == "12.40%"

    assert "credit-ebitda-adj" in _task_slugs(s, _new_task(env, env["priv_credit"], P + "ana"))
    t_priv_mix = _new_task(env, env["priv_mixed"], P + "ana")
    assert "credit-ebitda-adj" not in _task_slugs(s, t_priv_mix)
    assert (
        s.post(f"/v1/tasks/{t_priv_mix}/scenarios/run", json={"slug": "credit-ebitda-adj"}).status_code == 404
    )

    assert (
        ok(
            s.patch(
                f"/v1/calculators/{published_id}", json={"actor": P + "divadmin", "agent_discoverable": False}
            ),
            200,
        )["agent_discoverable"]
        is False
    )
    assert (
        s.patch(
            f"/v1/calculators/{published_id}", json={"actor": P + "divadmin", "agent_discoverable": True}
        ).status_code
        == 409
    )

    assert (
        _promote(
            s,
            cid,
            "ana",
            "global",
            "firm-standard-return",
            desired_agent_discoverable=True,
            rationale="Promote firm-wide",
        ).status_code
        == 422
    )
    ok(
        s.post(
            f"/v1/calculators/{cid}/versions",
            json={
                "actor": P + "ana",
                "document": _fund_doc("Credit Adjusted Return Firm", carry=30.0),
                "test_cases": _golden(11.85, "Firm 15%"),
                "change_note": "Add golden test for firm-wide promotion",
            },
        )
    )
    g_promo = _promote(
        s,
        cid,
        "ana",
        "global",
        "firm-standard-return",
        desired_agent_discoverable=True,
        rationale="Promote firm-wide",
    ).json()["request"]
    g_id = g_promo["request_id"]
    assert len(g_promo["stages"]) == 2
    assert _decide(s, g_id, "comp").status_code == 403
    st1 = ok(_decide(s, g_id, "plat"), 200)
    assert st1["applied"] is False and st1["request"]["current_stage"] == 1
    assert _decide(s, g_id, "plat").status_code == 403
    assert ok(_decide(s, g_id, "comp"), 200)["applied"] is True

    late_id = ok(
        _promote(s, cid, "ana", "division", "credit-late", target_division_id=P + "credit", rationale="Late"),
        201,
    )["request"]["request_id"]
    from session_svc.app import db

    with db.tx() as conn:
        conn.execute(
            "update calculator_promotion_request set created_at = now() - interval '400 days' where request_id = %s",
            (late_id,),
        )
    assert _decide(s, late_id, "divadmin").status_code == 409
    assert (
        s.get(f"/v1/calculator-promotions/{late_id}", params={"viewer": P + "ana"}).json()["status"]
        == "expired"
    )


def test_three_feature_flags_hierarchy_and_room_files_separation(env):
    s = env["s"]

    eff = s.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff["calculators"] is True
    assert "calculators.agents" not in eff and "calculators.user_authoring" not in eff

    room_sc_id = ok(
        s.post(
            f"/v1/spaces/{env['credit_space']}/scenarios",
            json={"created_by": P + "ana", "template_id": "rate-shock"},
        ),
        201,
    )["scenario_id"]
    t1 = _new_task(env, env["credit_space"], P + "ana")
    assert all(f["artifact_id"] != room_sc_id for f in s.get(f"/v1/tasks/{t1}/room-files").json())
    assert any(c.get("scenario_id") == room_sc_id for c in s.get(f"/v1/tasks/{t1}/calculators").json())

    ok(
        s.post(
            "/v1/features/calculators/kill",
            json={"actor": P + "plat", "killed": True, "reason": "Emergency stop"},
        )
    )
    eff_killed = s.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff_killed["calculators"] is False
    assert s.get(f"/v1/tasks/{t1}/calculators").json() == []
    assert s.post(f"/v1/tasks/{t1}/scenarios/list", json={}).status_code == 403
    assert s.post(f"/v1/tasks/{t1}/scenarios/run", json={"scenario_id": room_sc_id}).status_code == 403
    assert s.post(f"/v1/tasks/{t1}/scenarios", json={"document": _fund_doc()}).status_code == 403
    assert s.post("/v1/calculators", json={"actor": P + "ana", "document": _fund_doc()}).status_code == 403
    assert s.get("/v1/calculators", params={"viewer": P + "ana"}).status_code == 403
    assert s.get(f"/v1/scenarios/{room_sc_id}", params={"viewer": P + "ana"}).status_code == 403
    assert (
        s.post(
            "/v1/calculators/clc_builtin_rate-shock/instantiate",
            json={"actor": P + "ana", "space_id": env["credit_space"]},
        ).status_code
        == 403
    )

    ok(
        s.post(
            "/v1/features/calculators/kill", json={"actor": P + "plat", "killed": False, "reason": "Restore"}
        )
    )


def test_fable_audit_security_regressions(env):
    """Regression suite covering Critical/High/Medium findings from the Claude Fable 5.2 audit."""
    s, sql = env["s"], env["sql"]

    assert (
        _create_calc(
            s, "ana", "bad-tol-calc", _fund_doc("Bad Tol"), test_cases=_golden(12.4, "Vacuous", 1e9)
        ).status_code
        == 422
    )

    cid = ok(
        _create_calc(
            s,
            "ana",
            "audit-regression-calc",
            _fund_doc("Audit Calc"),
            when_to_use="Use for audit regression tests.",
            test_cases=_golden(),
        ),
        201,
    )["calc_id"]

    renamed_doc = _fund_doc("Renamed Output")
    renamed_doc["formulas"][-1]["name"] = "net_renamed"
    renamed_doc["outputs"][0]["name"] = "net_renamed"
    assert (
        s.post(
            f"/v1/calculators/{cid}/versions", json={"actor": P + "ana", "document": renamed_doc}
        ).status_code
        == 422
    )

    p1 = ok(
        _promote(
            s,
            cid,
            "ana",
            "division",
            "audit-credit-calc",
            target_division_id=P + "credit",
            desired_agent_discoverable=True,
            rationale="Audit test",
        ),
        201,
    )["request"]
    req_id, snap_sha = p1["request_id"], p1["document_sha256"]

    assert s.post(f"/v1/internal/calculator-promotions/{req_id}/apply", json={}).status_code == 409
    assert (
        _promote(
            s,
            cid,
            "ana",
            "division",
            "audit-credit-calc",
            target_division_id=P + "credit",
            desired_agent_discoverable=False,
        ).status_code
        == 409
    )

    assert (
        s.post(
            f"/v1/calculator-promotions/{req_id}/cancel", json={"actor": P + "ana", "reason": "Test cancel"}
        ).status_code
        == 200
    )
    after_cancel = s.get(f"/v1/calculator-promotions/{req_id}", params={"viewer": P + "ana"}).json()
    assert (
        after_cancel["status"] == "cancelled"
        and after_cancel.get("document_snapshot") is None
        and after_cancel["document_sha256"] == snap_sha
    )
    db_row = sql(
        "select document_snapshot, test_cases_snapshot from calculator_promotion_request where request_id = %s",
        req_id,
    )[0]
    assert db_row["document_snapshot"] is None and db_row["test_cases_snapshot"] is None

    p2 = ok(
        _promote(
            s,
            cid,
            "ana",
            "division",
            "audit-credit-calc",
            target_division_id=P + "credit",
            desired_agent_discoverable=True,
            rationale="Audit test 2",
        ),
        201,
    )["request"]
    req2_id, req2_sha = p2["request_id"], p2["document_sha256"]
    assert _decide(s, req2_id, "divadmin", reviewed_sha256="0" * 64).status_code == 409
    credit_pub_id = ok(_decide(s, req2_id, "divadmin", reviewed_sha256=req2_sha), 200)["request"][
        "applied_calc_id"
    ]

    assert (
        s.patch(
            f"/v1/calculators/{credit_pub_id}",
            json={"actor": P + "divadmin", "when_to_use": "INJECTED PROMPT"},
        ).status_code
        == 409
    )

    cara_calc = _create_calc(
        s, "cara", "cara-attack", _fund_doc("Attacker Doc"), test_cases=_golden(name="Base")
    ).json()["calc_id"]
    assert (
        _promote(
            s,
            cara_calc,
            "cara",
            "division",
            "stolen",
            target_division_id=P + "wealth",
            target_calc_id=credit_pub_id,
        ).status_code
        == 404
    )

    assert (
        s.put(
            "/v1/calculators/approval-policies/division",
            json={"actor": P + "plat", "division_id": P + "credit", "stages": []},
        ).status_code
        == 422
    )
    div_own = _create_calc(
        s, "divadmin", "divadmin-self-test", _fund_doc("Self Test"), test_cases=_golden(name="Base")
    ).json()["calc_id"]
    self_req = _promote(
        s, div_own, "divadmin", "division", "divadmin-self-test", target_division_id=P + "credit"
    ).json()["request"]["request_id"]
    _set_div_policy(s, allow_self_approve=True)
    assert _decide(s, self_req, "divadmin").status_code == 403
    _set_div_policy(s, allow_self_approve=False)

    sc_room = s.post(
        f"/v1/spaces/{env['credit_space']}/scenarios",
        json={"created_by": P + "ana", "template_id": "rate-shock"},
    ).json()["scenario_id"]
    t_list = _new_task(env, env["credit_space"], P + "ana")
    assert s.post(f"/v1/tasks/{t_list}/scenarios/list", json={"include_room": True}).status_code == 200
    reads = sql(
        "select object_ref, label_id from read_log where task_id = %s and server = 'scenarios'", t_list
    )
    assert any(r["object_ref"] == sc_room and r["label_id"] is not None for r in reads)

    sql(
        "update division set group_ids = %s where division_id = %s", [P + "credit", P + "quant"], P + "credit"
    )
    q_calc = _create_calc(
        s, "ana", "quant-alpha-model", _fund_doc("Quant Alpha"), test_cases=_golden(name="Base")
    ).json()["calc_id"]
    q_promo = _promote(
        s,
        q_calc,
        "ana",
        "group",
        "quant-alpha-model",
        target_group_id=P + "quant",
        desired_agent_discoverable=True,
    ).json()["request"]["request_id"]
    assert _decide(s, q_promo, "plat").status_code == 200
    t_div_h4 = _new_task(env, env["credit_space"], P + "ana")
    assert "quant-alpha-model" not in _task_slugs(s, t_div_h4)
    assert (
        s.post(f"/v1/tasks/{t_div_h4}/scenarios/run", json={"slug": "quant-alpha-model"}).status_code == 404
    )
    assert "quant-alpha-model" in _task_slugs(s, _new_task(env, env["ana_personal"], P + "ana"))

    copied_cid = ok(
        s.post(
            "/v1/calculators",
            json={"actor": P + "ana", "from_scenario_id": sc_room, "slug": "copied-labelled-room"},
        ),
        201,
    )["calc_id"]
    assert (
        len(sql("select label_ids from calculator_def where calc_id = %s", copied_cid)[0]["label_ids"] or [])
        > 0
    )
    assert _promote(s, copied_cid, "ana", "global", "laundered-global").status_code == 422

    pr_req = ok(
        _promote(
            s,
            cid,
            "ana",
            "space",
            "deal-room-calc",
            target_space_id=env["priv_credit"],
            desired_agent_discoverable=True,
        ),
        201,
    )["request"]
    assert pr_req["stages"][0]["kind"] == "room_peer"
    assert _decide(s, pr_req["request_id"], "boris").status_code == 200

    ok(s.patch(f"/v1/calculators/{cid}", json={"actor": P + "ana", "agent_discoverable": True}))
    _set_flag(s, "calculators", "disable", "Audit M2/M8")
    t_m2 = _new_task(env, env["ana_personal"], P + "ana")
    assert s.post(f"/v1/tasks/{t_m2}/scenarios", json={"document": _fund_doc()}).status_code == 403
    assert (
        s.post(
            f"/v1/calculators/{cid}/instantiate", json={"actor": P + "ana", "space_id": env["ana_personal"]}
        ).status_code
        == 403
    )
    assert "audit-regression-calc" not in _task_slugs(s, t_m2)
    t_m8 = _new_task(env, env["credit_space"], P + "ana")
    assert all(
        it["artifact_id"] != sc_room
        for it in s.post(f"/v1/tasks/{t_m8}/room-files/search", json={"query": ""}).json()["items"]
    )
    assert s.post(f"/v1/tasks/{t_m8}/room-files/read", json={"artifact_id": sc_room}).status_code == 404
    _set_flag(s, "calculators", "enable", "Restore")

    sql("delete from calculator_def where calc_id = %s", cid)
    kept = sql(
        "select request_id, source_calc_id, status from calculator_promotion_request where request_id = %s",
        req2_id,
    )
    assert len(kept) == 1 and kept[0]["status"] == "applied" and kept[0]["source_calc_id"] is None


def test_calculators_saved_with_whole_percent_table_keys_can_still_be_used_but_new_ones_are_refused(
    env, monkeypatch
):
    s = env["s"]
    doc = _fund_doc("Tiered carry")
    doc["tables"] = [{"name": "tiers", "type": "percent", "keys": [0, 8, 15], "values": [0, 10, 20]}]
    doc["formulas"][1]["formula"] = "max(after_fee - hurdle, 0) * lookup(tiers, gross_return)"
    refused = _create_calc(s, "ana", "tiered-carry", doc)
    assert refused.status_code == 422 and "write 0.15 for 15%" in refused.text
    checked = ok(s.post("/v1/calculators/validate", json={"actor": P + "ana", "document": doc}))
    assert not checked["valid"] and "write 0.15 for 15%" in checked["problems"][0]

    with monkeypatch.context() as before:
        before.setattr("session_svc.calculators.model.normalising._table_keys", lambda *_: None)
        cid = ok(_create_calc(s, "ana", "tiered-carry", doc), 201)["calc_id"]
    room = ok(
        s.post(
            f"/v1/calculators/{cid}/instantiate", json={"actor": P + "ana", "space_id": env["ana_personal"]}
        ),
        201,
    )
    ok(s.get(f"/v1/scenarios/{room['scenario_id']}", params={"viewer": P + "ana"}))
    case = {"saved_by": P + "ana", "cases": [{"name": "Low", "values": {"gross_return": 5}}]}
    saved = ok(s.post(f"/v1/scenarios/{room['scenario_id']}/versions", json=case), 201)
    fork = ok(
        s.post("/v1/calculators", json={"actor": P + "ana", "slug": "tiered-carry-3", "from_calc_id": cid}),
        201,
    )
    for got in (room, saved, fork):
        assert got["document"]["tables"][0]["keys"] == [0, 8, 15]
        assert any("write 0.15 for 15%" in w for w in got["warnings"])
    changed = s.post(
        f"/v1/scenarios/{room['scenario_id']}/versions",
        json={"saved_by": P + "ana", "document": saved["document"]},
    )
    assert changed.status_code == 422 and "write 0.15 for 15%" in changed.text


def test_a_calculator_with_restricted_labels_is_copied_only_into_rooms_that_permit_them(env):
    s = env["s"]
    in_room = ok(
        s.post(
            f"/v1/spaces/{env['credit_space']}/scenarios",
            json={"created_by": P + "ana", "template_id": "rate-shock"},
        ),
        201,
    )["scenario_id"]
    cid = ok(
        s.post(
            "/v1/calculators",
            json={"actor": P + "ana", "from_scenario_id": in_room, "slug": "labelled-copy"},
        ),
        201,
    )["calc_id"]
    assert env["sql"]("select label_ids from calculator_def where calc_id = %s", cid)[0]["label_ids"]

    def copy_into(space: str):
        return s.post(f"/v1/calculators/{cid}/instantiate", json={"actor": P + "ana", "space_id": env[space]})

    ok(copy_into("priv_credit"), 201)
    refused = copy_into("priv_mixed")
    assert refused.status_code == 403
    assert "not permitted in the destination room" in refused.json()["detail"]
