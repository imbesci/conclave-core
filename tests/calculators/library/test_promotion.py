from __future__ import annotations

from tests.calculators.library.helpers import (
    P,
    _create_calc,
    _decide,
    _fund_doc,
    _golden,
    _new_task,
    _promote,
    _task_slugs,
)
from tests.conftest import ok


def test_promotion_snapshots_separation_of_duties_and_private_rooms(env):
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
