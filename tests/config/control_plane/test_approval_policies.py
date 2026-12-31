from __future__ import annotations

from tests.config.control_plane.helpers import _decide, _end, _gate, _pol, _read


def test_declarative_multi_stage_approval_policy_simulator_and_separation_of_duties(
    apps, cfg_world, credit_room
):
    s, f = apps["session"], cfg_world["f"]
    pol = _pol(
        s,
        "cfg_div",
        name="Credit sandbox export dual-approval",
        owner_tier="division",
        division_id="div_credit",
        tool_pattern="sandbox.export",
        label_groups=["cfg-cr"],
        stages=[{"role": "requester"}, {"role": "compliance"}],
    ).json()
    assert pol["policy_id"].startswith("apol_")

    sim = s.post(
        "/v1/policies/simulate-approval",
        json={
            "actor": "cfg_comp",
            "space_id": "div_credit-gen",
            "tool": "sandbox.export",
            "label_ids": [cfg_world["cr"]],
            "args": {"path": "out.csv"},
        },
    ).json()
    assert sim["required"] is True and [st["role"] for st in sim["stages"]] == ["requester", "compliance"]
    sim_ok = s.post(
        "/v1/policies/simulate-approval",
        json={
            "actor": "cfg_comp",
            "space_id": "div_credit-gen",
            "tool": "store1.search",
            "label_ids": [cfg_world["cr"]],
            "args": {},
        },
    ).json()
    assert sim_ok["required"] is False

    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    _read(s, tid, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-1"}])
    gate = _gate(s, tid, "sandbox.export", {"path": "out.csv"}).json()
    assert gate["status"] == "approval_required" and len(gate["stages"]) == 2
    apr_id = gate["approval_id"]

    assert _decide(s, apr_id, "cfg_comp").status_code == 403
    st1 = _decide(s, apr_id, "cfg_user").json()
    assert st1["status"] == "pending" and st1["current_stage"] == 1
    assert _decide(s, apr_id, "cfg_user").status_code == 403
    assert any(
        a["approval_id"] == apr_id for a in s.get("/v1/approvals", params={"principal_id": "cfg_comp"}).json()
    )
    assert _decide(s, apr_id, "cfg_comp").json()["status"] == "approved"

    assert _gate(s, tid, "sandbox.export", {"path": "out.csv"}).json()["status"] == "approved"
    _end(s, tid)


def test_division_space_admission_preview_edit_concurrency_and_playbooks(apps, cfg_world, credit_room):
    s, f = apps["session"], cfg_world["f"]
    assert (
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={"actor": "cfg_div", "name": "Bad Space", "admission": [["cfg-deal"]]},
        ).status_code
        == 403
    )

    adm = {"actor": "cfg_div", "admission": [["cfg-cr", "cfg-res"]], "label_mode": "strict"}
    prev = s.post("/v1/spaces/div_credit-gen/admission/preview", json=adm).json()
    assert prev["current_members"] >= 2 and prev["would_remove_count"] == 0

    ep_before = s.get("/v1/spaces/div_credit-gen").json()["current_epoch"]
    assert s.patch("/v1/spaces/div_credit-gen/admission", json=adm).json()["epoch"] == ep_before + 1

    t1 = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    t2 = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    assert (
        s.post(
            "/v1/tasks",
            json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"},
        ).status_code
        == 429
    )
    _end(s, t1)
    _end(s, t2)

    pb1 = s.post(
        "/v1/playbooks",
        json={
            "actor": "cfg_div",
            "division_id": "div_credit",
            "space_id": "div_credit-gen",
            "slug": "stress-test",
            "name": "Credit +200bp Stress Test",
            "prompt_template": "Run +200bp stress test on {input}",
            "steps": [{"kind": "agent", "role": "lead"}, {"kind": "review_gate", "role": "reviewer"}],
            "schedule_cron": "0 7 * * 1-5",
            "schedule_enabled": False,
        },
    ).json()
    assert pb1["version"] == 1
    assert (
        s.patch(
            f"/v1/playbooks/{pb1['playbook_id']}/schedule",
            json={"actor": "cfg_div", "schedule_enabled": True},
        ).json()["schedule_enabled"]
        is True
    )
