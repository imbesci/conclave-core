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


def test_library_access_cannot_be_widened(env):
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
