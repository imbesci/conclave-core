"""Feature flags: defaults, scoped allow/deny, private-room policy, ownership, Temporal approvals, safety invariants, and tool gating."""

import os
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg.rows import dict_row

P = "ff_"


def _sql(q, *args):
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        cur = conn.execute(q, args)
        return cur.fetchall() if cur.description else None


@pytest.fixture(scope="module")
def core(apps):
    s = apps["session"]
    for g in ("credit", "wealth", "pilot"):
        s.post("/v1/groups", json={"group_id": P + g, "display_name": g.title()}).raise_for_status()
    for who, groups in (
        ("super", ["credit"]),
        ("plat", ["credit"]),
        ("comp", ["credit"]),
        ("owner", ["credit"]),
        ("ana", ["credit"]),
        ("ben", ["wealth"]),
        ("both", ["credit", "wealth"]),
    ):
        s.post(
            "/v1/principals",
            json={"principal_id": P + who, "display_name": who.title(), "groups": [P + g for g in groups]},
        ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={"actor": "system", "division_id": P + "credit", "display_name": "Credit", "group_ids": [P + "credit"]},
    ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={"actor": "system", "division_id": P + "wealth", "display_name": "Wealth", "group_ids": [P + "wealth"]},
    ).raise_for_status()
    for who, role in (("super", "super_admin"), ("plat", "platform_admin"), ("comp", "compliance_admin")):
        s.post("/v1/roles", json={"principal_id": P + who, "role": role, "scope_id": "*"}).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "ff_lead",
            "version": 1,
            "tools": ["docs.search", "scenarios.create", "diagrams.create", "grids.read"],
            "model": "m",
            "description": "d",
        },
    ).raise_for_status()
    yield s
    _sql("delete from feature_change_request")
    _sql("delete from feature_flag_rule")
    _sql(
        """update feature_flag
           set default_enabled = true, kill_switched = false, kill_reason = '', killed_by = null, killed_at = null,
               private_room_policy = null,
               owners = '[{"kind":"role","id":"platform_admin"}]'::jsonb,
               approval_policy = '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb"""
    )
    _sql("update feature_flag_settings set private_room_policy = 'acting_user'")
    _sql("delete from principal_role where principal_id = %s", P + "super")


def test_defaults_on_and_catalog_rbac(core):
    eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff["data_rooms"] is True
    assert eff["calculators"] is True
    assert eff["diagrams"] is True
    assert eff["automations.workflows"] is True
    assert eff["sandbox.python"] is True

    # H6: Regular user cannot read full governance catalog or groups!
    assert core.get("/v1/features/catalog", params={"viewer": P + "ana"}).status_code == 403
    # Governor gets full catalog including roles & groups
    gov_cat = core.get("/v1/features/catalog", params={"viewer": P + "super"}).json()
    assert gov_cat["can_govern"] is True
    assert len(gov_cat["roles"]) > 0 and len(gov_cat["groups"]) > 0

    # M3: Regular user cannot file change requests or probe private rooms!
    assert (
        core.post(
            "/v1/feature-requests",
            json={"actor": P + "ana", "feature_key": "calculators", "action": "disable"},
        ).status_code
        == 403
    )


def test_catalog_lists_features_that_have_no_row_yet(core):
    # An upgrade can bring features that no migration added a row for: the page lists them without an admin saving first.
    new = ["platform_tools", "platform_tools.find_work", "platform_tools.start_session", "platform_tools.needs_me",
           "platform_tools.copy_to_room", "platform_tools.create_grid", "platform_tools.post_to_room",
           "platform_tools.save_draft"]
    _sql("delete from feature_flag where feature_key = any(%s)", new)
    cat = core.get("/v1/features/catalog", params={"viewer": P + "super"}).json()
    listed = {f["feature_key"]: f for f in cat["features"]}
    assert set(new) <= set(listed)
    assert listed["platform_tools"]["display_name"] == "Agents use Conclave for people"
    assert all(listed[k]["default_enabled"] and listed[k]["effective_for_viewer"] for k in new)


def test_scoped_precedence_kill_switch_and_parent_cascade(core):
    # Configure calculators with strict 4-eyes owner approval (allow_owner_self_approve=false)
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

    # Non-governor owner sees ONLY calculators in catalog, with no roles/groups leaked (H6)
    owner_cat = core.get("/v1/features/catalog", params={"viewer": P + "owner"}).json()
    assert [f["feature_key"] for f in owner_cat["features"]] == ["calculators"]
    assert owner_cat["roles"] == [] and owner_cat["groups"] == []

    # Disable calculators globally (owner, disable_requires_approval=false -> instant)
    r = core.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "calculators", "action": "disable", "reason": "Stage rollout"},
    )
    assert r.status_code == 201 and r.json()["applied"] is True, r.text
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["calculators"] is False

    # Allow calculators for credit division: requires second owner approval (SoD)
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
    assert core.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "plat", "allow": True}).status_code == 403
    dec = core.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "owner", "allow": True})
    assert dec.status_code == 200 and dec.json()["applied"] is True, dec.text

    assert core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["calculators"] is True
    assert core.get("/v1/features/effective", params={"principal_id": P + "ben"}).json()["features"]["calculators"] is False

    # Same-rank deny wins for user in BOTH credit & wealth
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
    assert core.get("/v1/features/effective", params={"principal_id": P + "both"}).json()["features"]["calculators"] is False

    # Parent kill switch cascades immediately to children; sole-owner default (allow_owner_self_approve=true) lets plat lift it without lockout (M4)
    kill = core.post("/v1/features/automations/kill", json={"actor": P + "plat", "killed": True, "reason": "Incident"})
    assert kill.status_code == 200 and kill.json()["applied"] is True
    eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff["automations"] is False and eff["automations.workflows"] is False and eff["automations.monitors"] is False
    unkill = core.post("/v1/features/automations/kill", json={"actor": P + "plat", "killed": False, "reason": "All clear"})
    assert unkill.status_code == 200 and unkill.json()["applied"] is True


def test_h2_h3_h4_m8_safe_reverts_and_kill_switch_isolation(core):
    # Setup diagrams: Compliance-gated 2-stage enable, currently disabled globally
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
        json={"actor": P + "owner", "feature_key": "diagrams", "action": "disable", "reason": "Start disabled"},
    ).raise_for_status()

    # H2: Owner attempts time-boxed disable on ALREADY-disabled feature -> revert must restore default_enabled=False (NOT True!)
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
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["diagrams"] is False

    # H3: Time-boxed allow over a permanent deny must restore the permanent deny on revert!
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
    core.post(f"/v1/feature-requests/{temp_allow}/decide", json={"principal_id": P + "owner", "allow": True}).raise_for_status()
    # M7: Final stage approves & applies immediately inside /decide!
    s2 = core.post(f"/v1/feature-requests/{temp_allow}/decide", json={"principal_id": P + "comp", "allow": True})
    assert s2.status_code == 200 and s2.json()["applied"] is True
    assert core.get("/v1/features/effective", params={"principal_id": P + "ben"}).json()["features"]["diagrams"] is True
    core.post(f"/v1/feature-requests/{temp_allow}/revert").raise_for_status()
    # Permanent deny rule is restored!
    rules = _sql("select effect from feature_flag_rule where feature_key = 'diagrams' and scope_kind = 'user' and scope_id = %s", P + "ben")
    assert rules and rules[0]["effect"] == "deny"

    # H4 + M8: Kill switch cannot be silently lifted by an `enable` request, and `lift_kill` only clears kill_switched
    core.post("/v1/features/diagrams/kill", json={"actor": P + "owner", "killed": True, "reason": "Emergency"}).raise_for_status()
    en = core.post(
        "/v1/feature-requests",
        json={"actor": P + "plat", "feature_key": "diagrams", "action": "enable", "reason": "Enable"},
    ).json()["request"]["request_id"]
    core.post(f"/v1/feature-requests/{en}/decide", json={"principal_id": P + "owner", "allow": True}).raise_for_status()
    core.post(f"/v1/feature-requests/{en}/decide", json={"principal_id": P + "comp", "allow": True}).raise_for_status()
    # Still killed even though default_enabled became True!
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["diagrams"] is False

    # Explicit lift_kill clears kill_switched cleanly
    lift = core.post("/v1/features/diagrams/kill", json={"actor": P + "plat", "killed": False, "reason": "Lift"})
    assert lift.status_code == 200 and lift.json()["applied"] is False
    lift_id = lift.json()["request"]["request_id"]
    assert lift.json()["request"]["action"] == "lift_kill"
    core.post(f"/v1/feature-requests/{lift_id}/decide", json={"principal_id": P + "owner", "allow": True}).raise_for_status()
    core.post(f"/v1/feature-requests/{lift_id}/decide", json={"principal_id": P + "comp", "allow": True}).raise_for_status()
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]["diagrams"] is True


def test_customizable_private_room_policy_and_tool_gating(core):
    room = core.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Mixed Room", "created_by": P + "ana", "members": [P + "ben"]},
    ).json()["space_id"]

    # calculators is currently allowed for credit (ana) and denied for wealth (ben)
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": room}).json()["features"]["calculators"] is True
    core.put("/v1/features/settings", json={"actor": P + "super", "private_room_policy": "intersection"}).raise_for_status()
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": room}).json()["features"]["calculators"] is False

    # Per-feature override back to acting_user
    core.put("/v1/features/calculators/governance", json={"actor": P + "super", "private_room_policy": "acting_user"}).raise_for_status()
    assert core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": room}).json()["features"]["calculators"] is True

    # Reset and verify tool gate + runtime config when diagrams is disabled
    core.put("/v1/features/calculators/governance", json={"actor": P + "super", "private_room_policy": "inherit"}).raise_for_status()
    core.put("/v1/features/settings", json={"actor": P + "super", "private_room_policy": "acting_user"}).raise_for_status()
    core.post("/v1/feature-requests", json={"actor": P + "owner", "feature_key": "diagrams", "action": "disable"}).raise_for_status()

    rt = core.get("/v1/config/runtime").json()
    assert "diagrams.*" in rt["disabled_feature_tools"]
    task = core.post("/v1/tasks", json={"agent_role": "ff_lead", "space_id": room, "requested_by": P + "ana"}).json()
    gate = core.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": task["task_id"], "tool": "diagrams.create", "args": {"title": "Arch"}},
    ).json()
    assert gate["status"] == "blocked" and "feature flag" in gate["reason"]
