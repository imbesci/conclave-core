from datetime import UTC, datetime, timedelta

from tests.features.flags.helpers import P, _sql


def test_defaults_on_and_catalog_rbac(core):
    eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    expected_keys = {
        "data_rooms",
        "calculators",
        "diagrams",
        "memory",
        "pages",
        "pages.store",
        "pages.libraries",
        "board",
        "sandbox_python",
        "office_deliverables",
        "in_browser_editing",
        "document_review",
        "ocr_scans",
        "inline_visuals",
        "monitors",
        "workflows",
        "playbooks",
        "skills",
        "digest",
        "parallel_subagents",
        "agent_questions",
        "platform_tools",
        "model_picker",
        "verification",
        "verification.answers",
        "desk_signoff",
        "redacted_releases",
        "external_file_sources",
        "custom_connectors",
        "outbound_actions",
        "microsoft_teams",
        "external_notifications",
    }
    assert set(eff.keys()) == expected_keys
    assert all(eff[k] is True for k in expected_keys)

    assert core.get("/v1/features/catalog", params={"viewer": P + "ana"}).status_code == 403
    gov_cat = core.get("/v1/features/catalog", params={"viewer": P + "super"}).json()
    assert gov_cat["can_govern"] is True
    assert len(gov_cat["roles"]) > 0 and len(gov_cat["groups"]) > 0

    assert (
        core.post(
            "/v1/feature-requests",
            json={"actor": P + "ana", "feature_key": "calculators", "action": "disable"},
        ).status_code
        == 403
    )


def test_catalog_lists_features_that_have_no_row_yet(core):
    new = ["platform_tools", "in_browser_editing", "parallel_subagents", "redacted_releases"]
    _sql("delete from feature_flag where feature_key = any(%s)", new)
    cat = core.get("/v1/features/catalog", params={"viewer": P + "super"}).json()
    listed = {f["feature_key"]: f for f in cat["features"]}
    assert set(new) <= set(listed)
    assert listed["platform_tools"]["display_name"] == "Agent platform actions"
    assert all(listed[k]["default_enabled"] and listed[k]["effective_for_viewer"] for k in new)


def test_scoped_precedence_kill_switch_and_parent_cascade(core):
    core.put(
        "/v1/features/calculators/governance",
        json={
            "actor": P + "super",
            "owners": [{"kind": "role", "id": "platform_admin"}, {"kind": "user", "id": P + "owner"}],
            "approval_policy": {
                "enable_stages": [{"kind": "owner", "label": "Owner"}],
                "disable_requires_approval": False,
                "allow_owner_self_approve": False,
                "reminder_hours": 24,
                "ttl_hours": 168,
            },
        },
    ).raise_for_status()

    owner_cat = core.get("/v1/features/catalog", params={"viewer": P + "owner"}).json()
    assert [f["feature_key"] for f in owner_cat["features"]] == ["calculators"]
    assert owner_cat["roles"] == [] and owner_cat["groups"] == []

    r = core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "plat",
            "feature_key": "calculators",
            "action": "disable",
            "reason": "Stage rollout",
        },
    )
    assert r.status_code == 201 and r.json()["applied"] is True, r.text
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"][
            "calculators"
        ]
        is False
    )

    req = core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "plat",
            "feature_key": "calculators",
            "action": "set_rule",
            "scope_kind": "division",
            "scope_id": P + "credit",
            "effect": "allow",
            "reason": "Credit desk pilot",
        },
    )
    assert req.status_code == 201 and req.json()["applied"] is False, req.text
    rid = req.json()["request"]["request_id"]
    assert (
        core.post(
            f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "plat", "allow": True}
        ).status_code
        == 403
    )
    dec = core.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "owner", "allow": True})
    assert dec.status_code == 200 and dec.json()["applied"] is True, dec.text

    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"][
            "calculators"
        ]
        is True
    )
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ben"}).json()["features"][
            "calculators"
        ]
        is False
    )

    core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "plat",
            "feature_key": "calculators",
            "action": "set_rule",
            "scope_kind": "division",
            "scope_id": P + "wealth",
            "effect": "deny",
            "reason": "Hold wealth",
        },
    ).raise_for_status()
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "both"}).json()["features"][
            "calculators"
        ]
        is False
    )

    kill = core.post(
        "/v1/features/workflows/kill", json={"actor": P + "plat", "killed": True, "reason": "Incident"}
    )
    assert kill.status_code == 200 and kill.json()["applied"] is True
    eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff["workflows"] is False and eff["monitors"] is True and eff["skills"] is True
    unkill = core.post(
        "/v1/features/workflows/kill", json={"actor": P + "plat", "killed": False, "reason": "All clear"}
    )
    assert unkill.status_code == 200 and unkill.json()["applied"] is True


def test_safe_reverts_and_kill_switch_isolation(core):
    core.put(
        "/v1/features/diagrams/governance",
        json={
            "actor": P + "super",
            "owners": [{"kind": "user", "id": P + "owner"}],
            "approval_policy": {
                "enable_stages": [
                    {"kind": "owner", "label": "Diagram owner"},
                    {"kind": "role", "id": "compliance_admin", "label": "Compliance"},
                ],
                "disable_requires_approval": False,
                "allow_owner_self_approve": False,
                "reminder_hours": 12,
                "ttl_hours": 72,
            },
        },
    ).raise_for_status()
    core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "owner",
            "feature_key": "diagrams",
            "action": "disable",
            "reason": "Start disabled",
        },
    ).raise_for_status()

    exp = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    sneaky = core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "owner",
            "feature_key": "diagrams",
            "action": "disable",
            "expires_at": exp,
            "reason": "Try bypass",
        },
    )
    assert sneaky.status_code == 201 and sneaky.json()["applied"] is True
    sneaky_id = sneaky.json()["request"]["request_id"]
    core.post(f"/v1/feature-requests/{sneaky_id}/revert").raise_for_status()
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["diagrams"]
        is False
    )

    core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "owner",
            "feature_key": "diagrams",
            "action": "set_rule",
            "scope_kind": "user",
            "scope_id": P + "ben",
            "effect": "deny",
            "reason": "Permanent deny for ben",
        },
    ).raise_for_status()
    temp_allow = core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "plat",
            "feature_key": "diagrams",
            "action": "set_rule",
            "scope_kind": "user",
            "scope_id": P + "ben",
            "effect": "allow",
            "expires_at": exp,
            "reason": "Temp exception",
        },
    ).json()["request"]["request_id"]
    core.post(
        f"/v1/feature-requests/{temp_allow}/decide", json={"principal_id": P + "owner", "allow": True}
    ).raise_for_status()
    s2 = core.post(
        f"/v1/feature-requests/{temp_allow}/decide", json={"principal_id": P + "comp", "allow": True}
    )
    assert s2.status_code == 200 and s2.json()["applied"] is True
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ben"}).json()["features"]["diagrams"]
        is True
    )
    core.post(f"/v1/feature-requests/{temp_allow}/revert").raise_for_status()
    rules = _sql(
        "select effect from feature_flag_rule where feature_key = 'diagrams' and scope_kind = 'user' and scope_id = %s",
        P + "ben",
    )
    assert rules and rules[0]["effect"] == "deny"

    core.post(
        "/v1/features/diagrams/kill", json={"actor": P + "owner", "killed": True, "reason": "Emergency"}
    ).raise_for_status()
    en = core.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "diagrams", "action": "enable", "reason": "Enable"},
    ).json()["request"]["request_id"]
    core.post(
        f"/v1/feature-requests/{en}/decide", json={"principal_id": P + "owner", "allow": True}
    ).raise_for_status()
    core.post(
        f"/v1/feature-requests/{en}/decide", json={"principal_id": P + "comp", "allow": True}
    ).raise_for_status()
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["diagrams"]
        is False
    )

    lift = core.post(
        "/v1/features/diagrams/kill", json={"actor": P + "plat", "killed": False, "reason": "Lift"}
    )
    assert lift.status_code == 200 and lift.json()["applied"] is False
    lift_id = lift.json()["request"]["request_id"]
    assert lift.json()["request"]["action"] == "lift_kill"
    core.post(
        f"/v1/feature-requests/{lift_id}/decide", json={"principal_id": P + "owner", "allow": True}
    ).raise_for_status()
    core.post(
        f"/v1/feature-requests/{lift_id}/decide", json={"principal_id": P + "comp", "allow": True}
    ).raise_for_status()
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["diagrams"]
        is True
    )


def test_customizable_private_room_policy_and_tool_gating(core):
    room = core.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Mixed Room", "created_by": P + "ana", "members": [P + "ben"]},
    ).json()["space_id"]

    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": room}).json()[
            "features"
        ]["calculators"]
        is True
    )
    core.put(
        "/v1/features/settings", json={"actor": P + "super", "private_room_policy": "intersection"}
    ).raise_for_status()
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": room}).json()[
            "features"
        ]["calculators"]
        is False
    )

    core.put(
        "/v1/features/calculators/governance",
        json={"actor": P + "super", "private_room_policy": "acting_user"},
    ).raise_for_status()
    assert (
        core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": room}).json()[
            "features"
        ]["calculators"]
        is True
    )

    core.put(
        "/v1/features/calculators/governance", json={"actor": P + "super", "private_room_policy": "inherit"}
    ).raise_for_status()
    core.put(
        "/v1/features/settings", json={"actor": P + "super", "private_room_policy": "acting_user"}
    ).raise_for_status()
    core.post(
        "/v1/feature-requests", json={"actor": P + "owner", "feature_key": "diagrams", "action": "disable"}
    ).raise_for_status()

    rt = core.get("/v1/config/runtime").json()
    assert "diagrams.*" in rt["disabled_feature_tools"]
    task = core.post(
        "/v1/tasks", json={"agent_role": "ff_lead", "space_id": room, "requested_by": P + "ana"}
    ).json()
    gate = core.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": task["task_id"], "tool": "diagrams.create", "args": {"title": "Arch"}},
    ).json()
    assert gate["status"] == "blocked" and "feature flag" in gate["reason"]
