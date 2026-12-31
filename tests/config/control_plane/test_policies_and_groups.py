from __future__ import annotations

from tests.config.control_plane.helpers import _div, _end, _gate, _plat, _pol
from tests.conftest import ok


def test_office_tools_inherit_export_and_load_data_policies_and_card_fields(apps, cfg_world, credit_room):
    """H2: sandbox.export and sandbox.load_data policies & disabled_tools cannot be bypassed via office_* tools."""
    s, f = apps["session"], cfg_world["f"]
    pol_exp = _pol(
        s,
        "cfg_comp",
        name="H2 Office export parity",
        owner_tier="compliance",
        division_id="div_credit",
        tool_pattern="sandbox.export",
        stages=[{"role": "requester"}, {"role": "compliance"}],
    ).json()
    pol_load = _pol(
        s,
        "cfg_comp",
        name="H2 Office load parity",
        owner_tier="compliance",
        division_id="div_credit",
        tool_pattern="sandbox.load_data",
        stages=[{"role": "requester"}],
    ).json()
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    try:
        g_exp = _gate(s, tid, "sandbox.office_create", {"path": "m.xlsx", "export_artifact": True}).json()
        assert g_exp["status"] == "approval_required" and len(g_exp["stages"]) == 2
        assert (
            _gate(s, tid, "sandbox.office_create", {"path": "m.xlsx", "export_artifact": False}).json()[
                "status"
            ]
            == "ok"
        )

        g_mut = _gate(
            s,
            tid,
            "sandbox.office_mutate",
            {"source": "a.docx", "output_path": "b.docx", "export_artifact": True},
        ).json()
        assert g_mut["status"] == "approval_required"
        card = next(
            a
            for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json()
            if a["approval_id"] == g_mut["approval_id"]
        )
        assert (
            card["summary"]["source"],
            card["summary"]["output_path"],
            card["summary"]["export_artifact"],
        ) == ("a.docx", "b.docx", True)

        assert (
            _gate(s, tid, "sandbox.office_inspect", {"artifact_id": "art_123"}).json()["status"]
            == "approval_required"
        )
        assert _gate(s, tid, "sandbox.office_inspect", {"path": "a.docx"}).json()["status"] == "ok"

        ok(_plat(s, "cfg_comp", "test disabled export parity", disabled_tools=["sandbox.export"]))
        try:
            assert (
                _gate(s, tid, "sandbox.office_create", {"path": "x.docx", "export_artifact": True}).json()[
                    "status"
                ]
                == "blocked"
            )
            assert (
                _gate(s, tid, "sandbox.office_create", {"path": "x.docx", "export_artifact": False}).json()[
                    "status"
                ]
                == "ok"
            )
        finally:
            ok(_plat(s, "cfg_comp", "restore disabled tools", disabled_tools=[]))
    finally:
        ok(
            s.patch(
                f"/v1/approval-policies/{pol_exp['policy_id']}", json={"actor": "cfg_comp", "enabled": False}
            )
        )
        ok(
            s.patch(
                f"/v1/approval-policies/{pol_load['policy_id']}", json={"actor": "cfg_comp", "enabled": False}
            )
        )
        _end(s, tid)


def test_admin_delete_policy_rbac_division_space_metadata_and_bridge_patch(apps, cfg_world):
    """Verify delete approval policy RBAC, admin division-space admission metadata, and bridge edit PATCH."""
    s = apps["session"]
    comp_pol = _pol(
        s,
        "cfg_comp",
        name="Temp Compliance Gate",
        owner_tier="compliance",
        tool_pattern="actions.email_send",
        stages=[{"role": "compliance"}],
    ).json()
    for actor in ("cfg_div", "cfg_plat"):
        assert (
            s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": actor}).status_code
            == 403
        )
    assert (
        ok(s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": "cfg_comp"}), 200)[
            "deleted"
        ]
        is True
    )
    assert all(
        p["policy_id"] != comp_pol["policy_id"]
        for p in s.get("/v1/approval-policies", params={"viewer": "cfg_comp"}).json()
    )

    div_pol = _pol(
        s,
        "cfg_div",
        name="Temp Division Gate",
        owner_tier="division",
        division_id="div_credit",
        tool_pattern="sandbox.export",
        stages=[{"role": "requester"}],
    ).json()
    assert (
        s.delete(f"/v1/approval-policies/{div_pol['policy_id']}", params={"actor": "cfg_plat"}).status_code
        == 403
    )
    assert (
        s.delete(f"/v1/approval-policies/{div_pol['policy_id']}", params={"actor": "cfg_div"}).status_code
        == 200
    )

    sp = ok(
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={"actor": "cfg_div", "name": "Credit Metadata Desk", "admission": [["cfg-cr"]]},
        ),
        200,
    )
    found_sp = next(
        (
            x
            for x in s.get("/v1/admin/division-spaces", params={"viewer": "cfg_div"}).json()
            if x["space_id"] == sp["space_id"]
        ),
        None,
    )
    assert (
        found_sp is not None
        and found_sp["admission"] == [["cfg-cr"]]
        and isinstance(found_sp["barriers"], list)
        and "label_mode" in found_sp
    )

    b = s.post(
        "/v1/channel-bindings",
        json={
            "actor": "cfg_div",
            "space_id": sp["space_id"],
            "provider": "teams",
            "external_channel_id": "C998877",
            "external_channel_name": "#old-desk",
        },
    ).json()
    patched = ok(
        s.patch(
            f"/v1/channel-bindings/{b['binding_id']}",
            json={
                "actor": "cfg_div",
                "external_channel_name": "#credit-desk-renamed",
                "webhook_url": "https://firm.webhook.office.com/webhookb2/T000/XXX",
                "post_agent_answers": False,
            },
        ),
        200,
    )
    assert (patched["external_channel_name"], patched["webhook_url"], patched["post_agent_answers"]) == (
        "#credit-desk-renamed",
        "https://firm.webhook.office.com/webhookb2/T000/XXX",
        False,
    )
    assert (
        s.patch(
            f"/v1/channel-bindings/{b['binding_id']}",
            json={"actor": "cfg_div", "webhook_url": "http://127.0.0.1/evil"},
        ).status_code
        == 400
    )
    ok(s.delete(f"/v1/channel-bindings/{b['binding_id']}", params={"actor": "cfg_div"}))


def test_a_division_takes_only_real_groups_and_tools(apps, cfg_world):
    """Groups come from the directory and tools from the catalogue. What a room still relies on can't be taken away."""
    from session_svc.app import db

    s = apps["session"]
    div = lambda: next(d for d in ok(s.get("/v1/divisions")) if d["division_id"] == "div_credit")
    before = div()

    r = _div(s, "cfg_plat", group_ids=["cfg-res", "cfg-cr", "cfg-crdit"])
    assert r.status_code == 400 and "cfg-crdit" in r.text
    r = _div(s, "cfg_plat", enabled_tools=["store1.*", "sandbx.*"])
    assert r.status_code == 400 and "sandbx.*" in r.text and "store1" not in r.text
    assert _div(s, "cfg_plat", enabled_tools=["store1.serch"]).status_code == 400
    made = s.post(
        "/v1/divisions",
        json={"actor": "cfg_plat", "division_id": "div_typo", "display_name": "T", "group_ids": ["nope"]},
    )
    assert made.status_code == 400
    assert div()["group_ids"] == before["group_ids"] and div()["enabled_tools"] == before["enabled_tools"]

    room = ok(
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={"actor": "cfg_div", "name": "Group Keeper", "admission": [["cfg-cr"]]},
        )
    )
    r = _div(s, "cfg_plat", group_ids=["cfg-res"])
    assert r.status_code == 409 and "Group Keeper" in r.text
    assert ok(_div(s, "cfg_plat", group_ids=[" cfg-cr", "cfg-res", "cfg-cr", "cfg-eq"]))["group_ids"] == [
        "cfg-cr",
        "cfg-res",
        "cfg-eq",
    ]
    ok(_div(s, "cfg_plat", group_ids=before["group_ids"]))

    with db.tx() as conn:
        conn.execute(
            "update division set enabled_tools = enabled_tools || '{old_server.*}' where division_id = 'div_credit'"
        )
    ok(_div(s, "cfg_plat", enabled_tools=[*before["enabled_tools"], "old_server.*", "crm.get"]))
    ok(_div(s, "cfg_plat", enabled_tools=before["enabled_tools"]))

    groups = {
        g["group_id"]: g
        for g in ok(s.get("/v1/divisions/div_credit/choices", params={"viewer": "cfg_plat"}))["groups"]
    }
    assert groups["cfg-cr"]["display_name"] == "Credit" and groups["cfg-cr"]["people"] == 2
    assert "Group Keeper" in groups["cfg-cr"]["rooms"] and groups["cfg-res"]["also_in"] == [
        "Equities Division"
    ]
    assert "cfg-deal" in groups
    limited = ok(s.get("/v1/divisions/div_credit/choices", params={"viewer": "cfg_div"}))
    own = {g["group_id"] for g in limited["groups"]}
    assert limited["barriers"] == []
    assert {"public", "private"} <= set(
        ok(s.get("/v1/divisions/div_credit/choices", params={"viewer": "cfg_comp"}))["barriers"]
    )
    assert own == set(before["group_ids"])
    assert s.get("/v1/divisions/div_equities/choices", params={"viewer": "cfg_div"}).status_code == 403
    assert room["space_id"]


def test_the_tool_catalog_lists_every_tool_an_agent_can_have(apps, cfg_world):
    from session_svc.agents.agent_tools_api import AGENT_TOOLS_MANIFEST

    s = apps["session"]
    listed = ok(s.get("/v1/tool-catalog", params={"viewer": "cfg_plat"}))
    names = {t["name"] for server in listed for t in server["tools"]}
    exempt = ("workflow_state.", "digest.", "events.")
    assert {t["name"] for t in AGENT_TOOLS_MANIFEST if not t["name"].startswith(exempt)} <= names
    assert not any(n.startswith(exempt) for n in names)
    assert {s["server_id"] for s in listed if s["firm_only"]} == {"history"}
    assert {
        "store1.search",
        "sandbox.python",
        "actions.email_send",
        "room_files.read",
        "memory.read",
    } <= names
    refused = s.patch(
        "/v1/divisions/div_credit", json={"actor": "cfg_plat", "enabled_tools": ["history.read"]}
    )
    assert refused.status_code == 400 and "history.read" in refused.text

    from session_svc.app import db

    with db.tx() as conn:
        conn.execute("""insert into connector_config (server_id, display_name, url, enabled, rollout_scope, allowed_divisions) values
                          ('cat_all', 'Cat all', 'https://a.example/mcp', true, 'global', '{}'),
                          ('cat_off', 'Cat off', 'https://a.example/mcp', false, 'global', '{}'),
                          ('cat_credit', 'Cat credit', 'https://a.example/mcp', true, 'divisions', '{div_credit}'),
                          ('cat_other', 'Cat other', 'https://a.example/mcp', true, 'divisions', '{div_equities}')""")
    try:

        def cats(viewer: str) -> set[str]:
            return {
                x["server_id"]
                for x in ok(s.get("/v1/tool-catalog", params={"viewer": viewer}))
                if x["server_id"].startswith("cat_")
            }

        assert cats("cfg_plat") == {"cat_all", "cat_off", "cat_credit", "cat_other"}
        assert cats("cfg_div") == {"cat_all", "cat_credit"}
    finally:
        with db.tx() as conn:
            conn.execute("delete from connector_config where server_id like 'cat\\_%'")
    assert s.get("/v1/tool-catalog", params={"viewer": "cfg_user"}).status_code == 403


def test_group_names_are_shown_only_to_people_who_write_rules_about_them(apps, cfg_world):
    s = apps["session"]

    def names(viewer: str) -> set[str]:
        return {g["group_id"] for g in ok(s.get("/v1/group-names", params={"viewer": viewer}))}

    credit = next(d for d in ok(s.get("/v1/divisions")) if d["division_id"] == "div_credit")
    assert names("cfg_div") and names("cfg_div") <= set(credit["group_ids"])
    assert names("cfg_div") < names("cfg_comp")
    assert s.get("/v1/group-names", params={"viewer": "cfg_user"}).status_code == 403
