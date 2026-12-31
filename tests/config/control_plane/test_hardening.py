from __future__ import annotations

from tests.config.control_plane.helpers import _decide, _end, _gate, _plat, _pol, _read
from tests.conftest import ok


def test_settings_cannot_be_bypassed(apps, cfg_world, credit_room):
    s, f = apps["session"], cfg_world["f"]
    for payload, code in [
        ({"name": "Squat", "space_id": "personal_victim"}, 400),
        ({"name": "Duplicate", "space_id": "div_credit-gen"}, 409),
        ({"name": "No Barrier", "barriers": []}, 403),
        ({"name": "Private Barrier", "barriers": ["private"]}, 403),
    ]:
        assert (
            s.post(
                "/v1/divisions/div_credit/spaces",
                json={"actor": "cfg_div", "admission": [["cfg-cr"]], **payload},
            ).status_code
            == code
        )

    comp_pol = _pol(
        s,
        "cfg_comp",
        name="Firm compliance rule",
        owner_tier="compliance",
        tool_pattern="actions.email_send",
        stages=[{"role": "requester"}, {"role": "compliance"}],
        enabled=True,
    ).json()
    assert (
        _pol(
            s,
            "cfg_div",
            policy_id=comp_pol["policy_id"],
            name="Hijacked",
            owner_tier="division",
            division_id="div_credit",
            tool_pattern="actions.email_send",
            stages=[{"role": "requester"}],
            enabled=False,
        ).status_code
        == 403
    )
    ok(
        s.patch(
            f"/v1/approval-policies/{comp_pol['policy_id']}", json={"actor": "cfg_comp", "enabled": False}
        )
    )

    priv = f.space("cfg_comp", name="Secret Private")
    for actor in ("cfg_div", "cfg_plat"):
        assert (
            s.post(
                "/v1/policies/simulate-approval",
                json={"actor": actor, "space_id": priv, "tool": "sandbox.export"},
            ).status_code
            == 404
        )
    sim_div = s.post(
        "/v1/policies/simulate-approval",
        json={
            "actor": "cfg_div",
            "space_id": "div_credit-gen",
            "tool": "sandbox.export",
            "label_ids": [cfg_world["cr"]],
        },
    ).json()
    assert "touched_groups" not in sim_div

    export_policy = _pol(
        s,
        "cfg_div",
        name="Credit sandbox export dual-approval",
        owner_tier="division",
        division_id="div_credit",
        tool_pattern="sandbox.export",
        label_groups=["cfg-cr"],
        stages=[{"role": "requester"}, {"role": "compliance"}],
    )
    assert export_policy.status_code < 300
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    _read(s, tid, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-2"}])
    g1 = _gate(s, tid, "sandbox.export", {"path": "a.csv"}, call_id="c1").json()
    g2 = _gate(s, tid, "sandbox.export", {"path": "a.csv"}, call_id="c2").json()
    assert g1["approval_id"] != g2["approval_id"]
    _end(s, tid, "cancelled")
    assert s.get(f"/v1/approvals/{g1['approval_id']}").json()["status"] == "cancelled"
    assert _decide(s, g1["approval_id"], "cfg_user").status_code == 409
    assert s.get(f"/v1/approvals/{g1['approval_id']}").json()["status"] == "cancelled"
    assert all(
        a["approval_id"] != g1["approval_id"]
        for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json()
    )

    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": "cfg_plat",
                "server_id": "sandbox",
                "display_name": "Sandbox",
                "replay_safe_tools": ["sandbox.exec"],
            },
        ).status_code
        == 400
    )
    assert _plat(s, "cfg_plat", "bad regex", export_deny_regex="[unclosed").status_code == 400
    assert _plat(s, "cfg_plat", "stops everything", export_deny_regex="falcon| ").status_code == 400
    ok(
        s.patch(
            "/v1/spaces/div_credit-gen/admission",
            json={"actor": "cfg_div", "admission": [["cfg-cr", "cfg-res"]], "label_mode": "strict"},
        )
    )
    assert (
        s.patch(
            "/v1/spaces/div_credit-gen/admission",
            json={"actor": "cfg_div", "admission": [["cfg-cr"]], "label_mode": "per_person"},
        ).status_code
        == 403
    )

    assert (
        s.post(
            "/v1/playbooks",
            json={
                "actor": "cfg_div",
                "division_id": "div_credit",
                "slug": "bad-cron",
                "name": "Bad Cron",
                "prompt_template": "hi there",
                "schedule_cron": "not a cron",
            },
        ).status_code
        == 400
    )
    f.role("cfg_user", "division_admin", "div_equities")
    assert any(r["role"] == "division_admin" for r in s.get("/v1/roles/cfg_user").json())
    ok(
        s.request(
            "DELETE",
            "/v1/roles",
            json={"principal_id": "cfg_user", "role": "division_admin", "scope_id": "div_equities"},
        )
    )
    assert all(r["role"] != "division_admin" for r in s.get("/v1/roles/cfg_user").json())


def test_no_role_escalation_stale_approvals_or_probing(apps, cfg_world, credit_room):
    s, p, f = apps["session"], apps["policy"], cfg_world["f"]

    for method, body in [
        (
            "POST",
            {"principal_id": "cfg_comp", "role": "platform_admin", "scope_id": "*", "granted_by": "cfg_comp"},
        ),
        (
            "POST",
            {"principal_id": "cfg_user", "role": "platform_admin", "scope_id": "*", "granted_by": "cfg_comp"},
        ),
        (
            "DELETE",
            {"principal_id": "cfg_plat", "role": "platform_admin", "scope_id": "*", "revoked_by": "cfg_comp"},
        ),
        (
            "POST",
            {
                "principal_id": "cfg_plat",
                "role": "division_admin",
                "scope_id": "div_credit",
                "granted_by": "cfg_plat",
            },
        ),
    ]:
        assert s.request(method, "/v1/roles", json=body).status_code == 403

    comp_rule = _pol(
        s,
        "cfg_comp",
        name="Secret deal-wall export rule",
        owner_tier="compliance",
        tool_pattern="actions.email_send",
        label_groups=["cfg-deal"],
        stages=[{"role": "requester"}, {"role": "compliance"}],
        enabled=True,
    ).json()
    try:
        assert s.get("/v1/approval-policies", params={"viewer": "cfg_user"}).json() == []
        plat_view = next(
            x
            for x in s.get("/v1/approval-policies", params={"viewer": "cfg_plat"}).json()
            if x["policy_id"] == comp_rule["policy_id"]
        )
        assert plat_view["label_groups"] == []
        comp_view = next(
            x
            for x in s.get("/v1/approval-policies", params={"viewer": "cfg_comp"}).json()
            if x["policy_id"] == comp_rule["policy_id"]
        )
        assert comp_view["label_groups"] == ["cfg-deal"]
        assert (
            s.post(
                "/v1/policies/simulate-approval",
                json={"space_id": "div_credit-gen", "tool": "actions.email_send"},
            ).status_code
            == 422
        )
    finally:
        ok(
            s.patch(
                f"/v1/approval-policies/{comp_rule['policy_id']}",
                json={"actor": "cfg_comp", "enabled": False},
            )
        )

    pol_1stage = _pol(
        s,
        "cfg_div",
        name="1-stage store1 export",
        owner_tier="division",
        division_id="div_credit",
        tool_pattern="actions.email_send",
        stages=[{"role": "requester"}],
        enabled=True,
    ).json()
    pol_2stage = _pol(
        s,
        "cfg_comp",
        name="2-stage credit email gate",
        owner_tier="compliance",
        tool_pattern="actions.email_send",
        label_groups=["cfg-cr"],
        stages=[{"role": "requester"}, {"role": "compliance"}],
        enabled=True,
    ).json()
    try:
        t_up = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
        args = {"to": ["cfg_div"], "subject": "Upgrade test", "body": "hello"}
        g1 = _gate(s, t_up, "actions.email_send", args).json()
        assert g1["status"] == "approval_required" and len(g1["stages"]) == 1
        assert _decide(s, g1["approval_id"], "cfg_user").json()["status"] == "approved"
        _read(s, t_up, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-up"}])
        g2 = _gate(s, t_up, "actions.email_send", args).json()
        assert g2["status"] == "approval_required" and len(g2["stages"]) == 2
        assert g2["stages"][1]["role"] == "compliance" and g2["stages"][1]["status"] == "pending"
        assert _decide(s, g2["approval_id"], "cfg_comp").json()["status"] == "approved"
        _end(s, t_up)
    finally:
        s.patch(
            f"/v1/approval-policies/{pol_1stage['policy_id']}", json={"actor": "cfg_div", "enabled": False}
        )
        s.patch(
            f"/v1/approval-policies/{pol_2stage['policy_id']}", json={"actor": "cfg_comp", "enabled": False}
        )

    assert (
        s.post(
            "/v1/spaces",
            json={"kind": "division", "name": "Bad Empty", "created_by": "cfg_comp", "admission": [[]]},
        ).status_code
        == 400
    )
    assert (
        s.post(
            "/v1/divisions", json={"division_id": "global", "display_name": "Global Collision"}
        ).status_code
        == 400
    )
    for bad_cron in ("99 99 99 99 99", "0/0 * * * *", "* * * * *"):
        assert (
            s.post(
                "/v1/playbooks",
                json={
                    "actor": "cfg_div",
                    "division_id": "div_credit",
                    "space_id": "div_credit-gen",
                    "slug": "bad-cron-bounds",
                    "name": "Bad Cron",
                    "prompt_template": "hello",
                    "schedule_cron": bad_cron,
                },
            ).status_code
            == 400
        )
    assert (
        _pol(
            s,
            "cfg_comp",
            name="Deadlock global div_admin",
            owner_tier="compliance",
            tool_pattern="sandbox.export",
            stages=[{"role": "division_admin"}],
        ).status_code
        == 400
    )
    priv2 = f.space("cfg_comp", name="Oracle Room")
    assert (
        _pol(
            s,
            "cfg_plat",
            name="Probe private",
            owner_tier="platform",
            space_id=priv2,
            tool_pattern="sandbox.export",
            stages=[{"role": "requester"}],
        ).status_code
        == 404
    )

    dual_lid = f.label(any_of=["cfg-cr", "cfg-eq"])
    assert (
        dual_lid
        not in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_plat"]}).json()["label_ids"]
    )
    f.principal("cfg_eq_only", "Eq Only", barrier="public", groups=["cfg-eq"], raw=True)
    assert (
        dual_lid in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_eq_only"]}).json()["label_ids"]
    )
    ok(_plat(s, "cfg_comp", "test strict permitted", default_label_mode="strict"))
    try:
        assert (
            dual_lid
            not in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_eq_only"]}).json()["label_ids"]
        )
    finally:
        ok(_plat(s, "cfg_comp", "restore per_person", default_label_mode="per_person"))
