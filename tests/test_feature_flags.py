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
    # The firm's policy is a platform setting, and those are only ever added to: back to the default with a new version.
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        from session_svc.config_common import append_platform_config, latest_platform_config

        if latest_platform_config(conn)["feature_private_room_policy"] != "acting_user":
            append_platform_config(conn, {"feature_private_room_policy": "acting_user"}, changed_by="system", reason="test reset")
    _sql("delete from principal_role where principal_id = %s", P + "super")


def test_defaults_on_and_catalog_rbac(core):
    eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    expected_keys = {
        "data_rooms", "calculators", "diagrams", "memory", "pages", "pages.store", "pages.libraries", "board",
        "sandbox_python", "office_deliverables", "in_browser_editing",
        "document_review", "ocr_scans", "inline_visuals",
        "monitors", "workflows", "playbooks", "skills", "digest",
        "parallel_subagents", "agent_questions", "platform_tools", "model_picker",
        "verification", "verification.answers",
        "desk_signoff", "redacted_releases", "external_file_sources", "custom_connectors",
        "outbound_actions", "microsoft_teams", "external_notifications",
    }
    assert set(eff.keys()) == expected_keys
    assert all(eff[k] is True for k in expected_keys)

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
    new = ["platform_tools", "in_browser_editing", "parallel_subagents", "redacted_releases"]
    _sql("delete from feature_flag where feature_key = any(%s)", new)
    cat = core.get("/v1/features/catalog", params={"viewer": P + "super"}).json()
    listed = {f["feature_key"]: f for f in cat["features"]}
    assert set(new) <= set(listed)
    assert listed["platform_tools"]["display_name"] == "Agent platform actions"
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

    # Standalone kill switch turns off workflows without touching unrelated features (like skills or monitors);
    # sole-owner default (allow_owner_self_approve=true) lets plat lift it without lockout (M4).
    kill = core.post("/v1/features/workflows/kill", json={"actor": P + "plat", "killed": True, "reason": "Incident"})
    assert kill.status_code == 200 and kill.json()["applied"] is True
    eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()["features"]
    assert eff["workflows"] is False and eff["monitors"] is True and eff["skills"] is True
    unkill = core.post("/v1/features/workflows/kill", json={"actor": P + "plat", "killed": False, "reason": "All clear"})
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


def _open_work(core) -> dict[str, str]:
    return {w["id"]: w["rev"] for w in core.get("/v1/supervised").raise_for_status().json() if w["kind"] == "feature"}


def test_an_open_request_is_listed_for_temporal_until_nothing_is_left_to_do(core):
    core.put(
        "/v1/features/calculators/governance",
        json={
            "actor": P + "super",
            "owners": [{"kind": "user", "id": P + "owner"}],
            "approval_policy": {
                "enable_stages": [{"kind": "owner"}, {"kind": "role", "id": "compliance_admin"}],
                "allow_owner_self_approve": False,
            },
        },
    ).raise_for_status()
    soon = datetime.now(UTC) + timedelta(hours=1)
    asked = core.post(
        "/v1/feature-requests",
        json={
            "actor": P + "plat", "feature_key": "calculators", "action": "set_rule", "scope_kind": "user", "scope_id": P + "ben",
            "effect": "allow", "expires_at": (soon + timedelta(hours=1)).isoformat(), "scheduled_for": soon.isoformat(),
        },
    )  # fmt: skip
    assert asked.status_code == 201, asked.text
    rid = asked.json()["request"]["request_id"]
    assert _open_work(core)[rid] == "pending:0"
    core.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "owner", "allow": True}).raise_for_status()
    assert _open_work(core)[rid] == "pending:1"  # the change of ``rev`` is what wakes the workflow
    core.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "comp", "allow": True}).raise_for_status()
    assert _open_work(core)[rid] == "scheduled:2"
    assert core.post(f"/v1/feature-requests/{rid}/apply").json()["status"] == "applied"
    assert _open_work(core)[rid] == "applied:2"  # it still has to be undone
    core.post(f"/v1/feature-requests/{rid}/revert").raise_for_status()
    assert rid not in _open_work(core)
    told = _sql("select kind from notification where principal_id = %s and source->>'feature_request_id' = %s", P + "plat", rid)
    assert "feature.reverted" in {t["kind"] for t in told}


def test_a_scheduled_change_that_can_no_longer_be_applied_ends_and_says_so(core):
    core.post(
        "/v1/features/data_rooms/kill", json={"actor": P + "super", "killed": True, "reason": "first"}
    ).raise_for_status()
    _sql(
        """insert into feature_change_request (request_id, feature_key, action, desired_state, reason, requested_by, stages,
                                               current_stage, status, scheduled_for, created_at)
           values ('freq_late', 'data_rooms', 'lift_kill', '{}', '', %s, '[{"kind": "owner", "status": "approved"}]', 1, 'scheduled',
                   now(), now() - interval '1 day')""",
        P + "plat",
    )
    r = core.post("/v1/feature-requests/freq_late/apply")
    assert r.status_code == 200 and r.json()["status"] == "cancelled" and "newer emergency kill" in r.json()["decision_reason"]
    assert "freq_late" not in _open_work(core)
    assert _sql("select kill_switched from feature_flag where feature_key = 'data_rooms'")[0]["kill_switched"] is True
    told = _sql("select title from notification where principal_id = %s and source->>'feature_request_id' = 'freq_late'", P + "plat")
    assert len(told) == 1 and "could not be applied" in told[0]["title"]


def test_a_decision_after_the_window_does_not_count_even_if_nothing_expired_the_request(core):
    """Temporal expires requests, and it may be away for a while."""
    _sql(
        """insert into feature_change_request (request_id, feature_key, action, desired_state, reason, requested_by, stages,
                                               current_stage, status, created_at)
           values ('freq_overdue', 'digest', 'disable', '{}', '', %s, '[{"kind": "owner", "status": "pending"}]', 0, 'pending',
                   now() - interval '400 days')""",
        P + "plat",
    )
    late = core.post("/v1/feature-requests/freq_overdue/decide", json={"principal_id": P + "super", "allow": True})
    assert late.status_code == 409 and "is over" in late.json()["detail"]
    assert _sql("select status from feature_change_request where request_id = 'freq_overdue'")[0]["status"] == "expired"
    assert _sql("select default_enabled from feature_flag where feature_key = 'digest'")[0]["default_enabled"] is True


def test_rules_that_ran_out_are_removed(core):
    from session_svc.app import db
    from session_svc.jobs import run_job

    _sql(
        """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, expires_at, created_by)
           values ('ffr_old', 'diagrams', 'group', %s, 'allow', now() - interval '1 minute', 'system')""",
        P + "pilot",
    )
    assert run_job(db, "feature-rules-prune") == 1
    assert not _sql("select 1 from feature_flag_rule where rule_id = 'ffr_old'")


def test_new_whole_feature_gates_subagents_sandbox_memory_releases_and_model_picker(core, apps):
    """Verify comprehensive whole-feature enforcement for newly consolidated and added flags."""
    broker = apps["broker"]
    sp = core.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Whole Flags Room", "created_by": P + "ana", "members": [P + "ana"]},
    ).json()["space_id"]
    core.post(
        "/v1/agent-definitions",
        json={
            "role": "ff_sub_lead",
            "version": 1,
            "tools": ["docs.search", "sandbox.*", "actions.*"],
            "model": "m",
            "description": "d",
        },
    ).raise_for_status()
    core.post(
        "/v1/agent-definitions",
        json={"role": "subagent", "version": 1, "tools": ["*"], "model": "m", "description": "sub"},
    ).raise_for_status()
    root_task = core.post(
        "/v1/tasks",
        json={"space_id": sp, "requested_by": P + "ana", "agent_role": "ff_sub_lead"},
    ).json()["task_id"]

    try:
        # 1. parallel_subagents: blocks child task creation and exposes "delegate" in task.disabled_feature_tools
        core.post("/v1/features/parallel_subagents/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        t_rec = core.get(f"/v1/tasks/{root_task}").json()
        assert "delegate" in t_rec["disabled_feature_tools"]
        child_r = core.post(
            "/v1/tasks",
            json={"parent_task_id": root_task, "agent_role": "subagent", "title": "Child"},
        )
        assert child_r.status_code == 403
        core.post("/v1/features/parallel_subagents/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()

        # 2. sandbox_python vs office_deliverables: independent until both off (then sandbox.* is blocked too, incl. broker)
        core.post("/v1/features/sandbox_python/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        assert broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.python"}).status_code == 403
        assert broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.acquire"}).status_code == 200
        assert core.get("/v1/slide-packs", params={"viewer": P + "ana"}).status_code == 200

        core.post("/v1/features/office_deliverables/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        assert core.get("/v1/slide-packs", params={"viewer": P + "ana"}).status_code == 403
        assert broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.office_create"}).status_code == 403
        assert broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.acquire"}).status_code == 403
        assert "sandbox.*" in core.get(f"/v1/tasks/{root_task}").json()["disabled_feature_tools"]
        core.post("/v1/features/sandbox_python/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()
        core.post("/v1/features/office_deliverables/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()

        # 3. redacted_releases blocks release listing/creation
        core.post("/v1/features/redacted_releases/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        assert core.get("/v1/releases", params={"viewer": P + "ana"}).status_code == 403
        core.post("/v1/features/redacted_releases/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()
        assert core.get("/v1/releases", params={"viewer": P + "ana"}).status_code == 200

        # 4. memory blocks human hub, room pins, and search notes
        core.post("/v1/features/memory/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        assert core.get("/v1/memories", params={"viewer": P + "ana"}).status_code == 403
        assert core.get(f"/v1/spaces/{sp}/memories", params={"viewer": P + "ana"}).status_code == 403
        core.post("/v1/features/memory/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()
        assert core.get("/v1/memories", params={"viewer": P + "ana"}).status_code == 200

        # 5. model_picker blocks default_thinking changes while still allowing theme updates
        core.post("/v1/features/model_picker/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        assert (
            core.patch(
                f"/v1/principals/{P}ana/preferences",
                json={"default_thinking": "high"},
            ).status_code
            == 403
        )
        assert (
            core.patch(
                f"/v1/principals/{P}ana/preferences",
                json={"theme": "dark"},
            ).status_code
            == 200
        )
        core.post("/v1/features/model_picker/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()
    finally:
        _sql("update feature_flag set default_enabled = true, kill_switched = false")


def test_migration_0073_preserves_denies_pilots_kills_and_timed_requests():
    """Verify migration 0073 against C1-C4 and H1-H2 on a seeded pre-0073 database."""
    import os
    from importlib import resources

    import psycopg
    from psycopg.rows import dict_row
    from session_svc.features import evaluate_features

    base = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
    scratch_db = "conclave_core_test_0073_audit"
    url = f"{base}/{scratch_db}"

    with psycopg.connect(f"{base}/postgres", autocommit=True) as admin:
        admin.execute(f"drop database if exists {scratch_db} with (force)")
        admin.execute(f"create database {scratch_db}")

    try:
        files = sorted(
            (f for f in resources.files("conclave_db").joinpath("migrations").iterdir() if f.name.endswith(".sql")),
            key=lambda f: f.name,
        )
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(
                "create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())"
            )
            for f in files:
                if f.name[:4] > "0075":
                    break
                sql_text = f.read_text()
                if "-- migrate: no-transaction" in sql_text:
                    for stmt in sql_text.split(";"):
                        if stmt.strip():
                            conn.execute(stmt)
                    conn.execute("insert into schema_migration (name) values (%s)", (f.name,))
                else:
                    with conn.transaction():
                        conn.execute(sql_text)
                        conn.execute("insert into schema_migration (name) values (%s)", (f.name,))

        with psycopg.connect(url, row_factory=dict_row) as conn:
            # Seed test principals
            for pid in ("admin", "u_denied", "u_pilot", "u_stale_child_allow", "u_mem_conflict", "u_normal"):
                conn.execute(
                    "insert into principal (principal_id, display_name) values (%s, %s) on conflict do nothing",
                    (pid, pid),
                )

            # Seed legacy flags as they existed at 0072
            legacy_flags = [
                ("automations", None, "automations", "Automations", False, False, 3),
                ("automations.workflows", "automations", "automations", "Workflows", True, False, 2),
                ("automations.monitors", "automations", "automations", "Monitors", True, True, 4),
                ("automations.playbooks", "automations", "automations", "Playbooks", True, False, 2),
                ("automations.skills", "automations", "automations", "Skills", True, False, 2),
                ("sandbox", None, "room_tools", "Sandbox", True, False, 2),
                ("sandbox.python", "sandbox", "room_tools", "Python", True, False, 2),
                ("sandbox.office_deliverables", "sandbox", "room_tools", "Office", True, False, 2),
                ("pinned_memory", None, "workspaces", "Pinned memory", True, False, 5),
                ("autonomous_memory", None, "workspaces", "Autonomous memory", True, False, 7),
                ("calculators", None, "workspaces", "Calculators", True, False, 1),
                ("calculators.agents", "calculators", "workspaces", "Calc agents", True, True, 2),
                ("platform_tools", None, "ai_controls", "Platform tools", True, False, 1),
                ("platform_tools.find_work", "platform_tools", "ai_controls", "Find work", True, True, 2),
                # C4: pre-existing target row with open state before migration runs
                ("monitors", None, "automations", "Monitors", True, False, 1),
            ]
            for fk, pk, cat, dn, de, ks, ver in legacy_flags:
                conn.execute(
                    """
                    insert into feature_flag (feature_key, parent_key, category, display_name, default_enabled, kill_switched, kill_reason, version)
                    values (%s, %s, %s, %s, %s, %s, %s, %s)
                    on conflict (feature_key) do update
                      set parent_key = excluded.parent_key,
                          default_enabled = excluded.default_enabled,
                          kill_switched = excluded.kill_switched,
                          kill_reason = excluded.kill_reason,
                          version = excluded.version
                    """,
                    (fk, pk, cat, dn, de, ks, "killed" if ks else "", ver),
                )

            # C1 & C2 rules:
            # - parent `automations` has default_enabled=false, allow for u_pilot, deny for u_denied
            # - child `automations.workflows` has allow for u_stale_child_allow (must NOT unlock when parent default=false!)
            # - parent `sandbox` has global deny (must carry to sandbox_python & office_deliverables!)
            conn.execute(
                """
                insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
                values
                  ('r_par_allow', 'automations', 'user', 'u_pilot', 'allow', 'admin'),
                  ('r_par_deny', 'automations', 'user', 'u_denied', 'deny', 'admin'),
                  ('r_child_allow', 'automations.workflows', 'user', 'u_stale_child_allow', 'allow', 'admin'),
                  ('r_sbx_gdeny', 'sandbox', 'global', '*', 'deny', 'admin'),
                  ('r_mem_deny', 'autonomous_memory', 'user', 'u_mem_conflict', 'deny', 'admin'),
                  ('r_mem_allow', 'pinned_memory', 'user', 'u_mem_conflict', 'allow', 'admin')
                """
            )
            # H2: active timed change requests on autonomous_memory (ver 7) and automations (ver 3)
            conn.execute(
                """
                insert into feature_change_request
                  (request_id, feature_key, action, desired_state, prior_state, reason, requested_by, status,
                   expires_at, applied_at, applied_flag_version)
                values
                  ('fcr_mem_timed', 'autonomous_memory', 'set_rule',
                   '{"scope_kind":"user","scope_id":"u_normal","effect":"deny"}'::jsonb,
                   '{"rule":null}'::jsonb, 'timed mem', 'admin', 'applied',
                   now() + interval '1 hour', now(), 7),
                  ('fcr_auto_timed', 'automations', 'disable',
                   '{}'::jsonb, '{"default_enabled":true}'::jsonb, 'timed auto', 'admin', 'applied',
                   now() + interval '1 hour', now(), 3)
                """
            )
            conn.commit()

        # Run 0076 migration
        mig_0073 = next(f for f in files if f.name.startswith("0076_"))
        with psycopg.connect(url, autocommit=True) as conn, conn.transaction():
            conn.execute(mig_0073.read_text())
            conn.execute("insert into schema_migration (name) values (%s)", (mig_0073.name,))

        with psycopg.connect(url, row_factory=dict_row) as conn:
            # C1: parent global deny on sandbox carried to sandbox_python & office_deliverables
            norm = evaluate_features(conn, "u_normal")
            assert norm["sandbox_python"] is False
            assert norm["office_deliverables"] is False

            # C1: parent user deny on automations kept workflows off for u_denied
            denied = evaluate_features(conn, "u_denied")
            assert denied["workflows"] is False
            assert denied["playbooks"] is False

            # C2: parent default_enabled=false + child allow does NOT unlock u_stale_child_allow
            stale = evaluate_features(conn, "u_stale_child_allow")
            assert stale["workflows"] is False
            # C2: parent default_enabled=false + parent allow pilot DOES keep u_pilot enabled
            pilot = evaluate_features(conn, "u_pilot")
            assert pilot["workflows"] is True
            assert pilot["playbooks"] is True

            # C3: memory merge prefers deny over allow on same scope
            mem_conflict = evaluate_features(conn, "u_mem_conflict")
            assert mem_conflict["memory"] is False

            # C4: pre-existing `monitors` row did NOT erase kill from `automations.monitors`
            mon_row = conn.execute("select kill_switched from feature_flag where feature_key = 'monitors'").fetchone()
            assert mon_row["kill_switched"] is True
            assert evaluate_features(conn, "u_pilot")["monitors"] is False

            # H1: killed sub-features escalated to whole feature kill
            calc_row = conn.execute("select kill_switched from feature_flag where feature_key = 'calculators'").fetchone()
            pt_row = conn.execute("select kill_switched from feature_flag where feature_key = 'platform_tools'").fetchone()
            assert calc_row["kill_switched"] is True
            assert pt_row["kill_switched"] is True

            # H2: active timed change requests align applied_flag_version with target flag version
            mem_ver = conn.execute("select version from feature_flag where feature_key = 'memory'").fetchone()["version"]
            mem_req = conn.execute(
                "select feature_key, applied_flag_version from feature_change_request where request_id = 'fcr_mem_timed'"
            ).fetchone()
            assert mem_req["feature_key"] == "memory"
            assert mem_req["applied_flag_version"] == mem_ver

            wf_ver = conn.execute("select version from feature_flag where feature_key = 'workflows'").fetchone()["version"]
            wf_req = conn.execute(
                "select applied_flag_version from feature_change_request where feature_key = 'workflows' and reverted_at is null"
            ).fetchone()
            assert wf_req is not None
            assert wf_req["applied_flag_version"] == wf_ver
    finally:
        with psycopg.connect(f"{base}/postgres", autocommit=True) as admin:
            admin.execute(f"drop database if exists {scratch_db} with (force)")


def test_audit_fixes_bridge_verification_signoff_tracked_changes_and_pilots(core):
    """Regression coverage for Claude 5.6 audit findings H3, H4, H6, H7, H8."""
    sp = core.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Audit Fix Room", "created_by": P + "ana", "members": [P + "ana", P + "ben"]},
    ).json()["space_id"]

    # Create an agent message and a docx artifact for H4, H7, H8
    core.post(
        "/v1/agent-definitions",
        json={"role": "ff_verif_lead", "version": 1, "tools": ["docs.search"], "model": "m", "description": "d"},
    ).raise_for_status()
    task_id = core.post(
        "/v1/tasks",
        json={"space_id": sp, "requested_by": P + "ana", "agent_role": "ff_verif_lead"},
    ).json()["task_id"]
    art = core.post(
        f"/v1/spaces/{sp}/uploads",
        json={
            "name": "memo.docx",
            "kind": "docx",
            "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "uploaded_by": P + "ana",
            "uri": "s3://test/memo_v1.docx",
            "content_sha256": "a" * 64,
            "size_bytes": 128,
        },
    ).json()
    msg = core.post(
        f"/v1/spaces/{sp}/messages",
        json={"kind": "agent", "author": "agent", "task_id": task_id, "body": {"text": "Revenue rose 14% to $42M."}},
    ).json()

    try:
        # H3: _check_bridge_egress blocks Teams webhooks when microsoft_teams is off
        from session_svc.bridge import _check_bridge_egress

        core.post("/v1/features/microsoft_teams/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            sp_row = conn.execute("select * from space where space_id = %s", (sp,)).fetchone()
            reason = _check_bridge_egress(
                conn,
                binding={"allowed_external_users": {}, "created_by": P + "ana"},
                space=sp_row,
                label_ids=[],
                permitted_label_ids=[],
            )
            assert reason is not None
            assert "disabled" in reason.lower()
        core.post("/v1/features/microsoft_teams/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()

        # H4: verification off forces room_modes.effective == "off" and wants_check == False
        _sql("update space set verification_mode = 'required' where space_id = %s", sp)
        core.post("/v1/features/verification/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        from session_svc.verification import room_modes, wants_check

        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            assert room_modes(conn, sp)["effective"] == "off"
            t_row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            assert wants_check(conn, t_row) is False

        # H8: verification off + desk_signoff on still allows desk approval; desk_signoff off disables can_approve
        verif_only_off = core.get(f"/v1/messages/{msg['message_id']}/verification", params={"viewer": P + "ben"}).json()
        assert verif_only_off["can_check"] is False
        assert verif_only_off["status"] == "none"
        assert verif_only_off["can_approve"] is True

        core.post("/v1/features/desk_signoff/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        signoff_off = core.get(f"/v1/messages/{msg['message_id']}/verification", params={"viewer": P + "ben"}).json()
        assert signoff_off["can_approve"] is False
        assert signoff_off["approvals"] == []
        core.post("/v1/features/desk_signoff/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()
        core.post("/v1/features/verification/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()

        # H7: in_browser_editing off blocks editor saves but still allows document_review tracked_changes saves
        core.post("/v1/features/in_browser_editing/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        r_ed = core.post(
            f"/v1/spaces/{sp}/artifacts/{art['artifact_id']}/versions",
            json={
                "uploaded_by": P + "ana",
                "name": "memo.docx",
                "kind": "docx",
                "uri": "s3://test/memo_v2_ed.docx",
                "content_sha256": "b" * 64,
                "size_bytes": 130,
                "source": "editor",
            },
        )
        assert r_ed.status_code == 403
        r_tc = core.post(
            f"/v1/spaces/{sp}/artifacts/{art['artifact_id']}/versions",
            json={
                "uploaded_by": P + "ana",
                "name": "memo.docx",
                "kind": "docx",
                "uri": "s3://test/memo_v2_tc.docx",
                "content_sha256": "c" * 64,
                "size_bytes": 132,
                "source": "tracked_changes",
            },
        )
        assert r_tc.status_code == 201
        core.post("/v1/features/in_browser_editing/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()

        # H6: room-only pilot shows up in scoped_pilots on GET /v1/features/effective
        _sql("update feature_flag set default_enabled = false where feature_key = 'diagrams'")
        _sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
               values ('ffr_pilot_sp', 'diagrams', 'space', %s, 'allow', 'admin')""",
            sp,
        )
        eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()
        assert eff["features"]["diagrams"] is False
        assert "diagrams" in eff["scoped_pilots"]
        eff_sp = core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": sp}).json()
        assert eff_sp["features"]["diagrams"] is True

        # High #7: user-level deny overrides space allow, so user must NOT appear in scoped_pilots!
        _sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
               values ('ffr_deny_ana_diag', 'diagrams', 'user', %s, 'deny', 'admin')""",
            P + "ana",
        )
        eff_denied = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()
        assert "diagrams" not in eff_denied["scoped_pilots"]
        assert core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": sp}).json()["features"]["diagrams"] is False
        _sql("delete from feature_flag_rule where rule_id = 'ffr_deny_ana_diag'")

        # High #5: user-level verification deny in a required room does NOT deadlock approval_requested / may_send
        _sql("update space set verification_mode = 'required' where space_id = %s", sp)
        _sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
               values ('ffr_deny_ana_verif', 'verification', 'user', %s, 'deny', 'admin')""",
            P + "ana",
        )
        from session_svc.send_gate import _required

        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            assert _required(conn, "approval", "apr_fake", sp, principal_id=P + "ana") is False
            assert _required(conn, "approval", "apr_fake", sp, principal_id=P + "ben") is True
        _sql("delete from feature_flag_rule where rule_id = 'ffr_deny_ana_verif'")
    finally:
        _sql("delete from feature_flag_rule where rule_id in ('ffr_pilot_sp', 'ffr_deny_ana_diag', 'ffr_deny_ana_verif')")
        _sql("update feature_flag set default_enabled = true, kill_switched = false")


def test_migration_0073_differential_zero_leaks_and_subfeature_escalations():
    """Differential before/after access check on 0073 (cross-scope zero-leak invariant, H1 default-off/deny escalation, High #3 timed revert safety)."""
    import os
    import random
    from importlib import resources

    import psycopg
    from psycopg.rows import dict_row
    from session_svc.features import evaluate_features

    base = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
    tpl_db = "conclave_core_test_0073_diff_tpl"
    work_db = "conclave_core_test_0073_diff_work"
    files = sorted(
        (f for f in resources.files("conclave_db").joinpath("migrations").iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    mig_0073 = next(f for f in files if f.name.startswith("0076_")).read_text()

    with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
        adm.execute(f"drop database if exists {work_db} with (force)")
        adm.execute(f"drop database if exists {tpl_db} with (force)")
        adm.execute(f"create database {tpl_db}")

    try:
        with psycopg.connect(f"{base}/{tpl_db}", autocommit=True) as c:
            for f in files:
                if f.name[:4] > "0075":
                    break
                sql_text = f.read_text()
                if "-- migrate: no-transaction" in sql_text:
                    for st in sql_text.split(";"):
                        if st.strip():
                            c.execute(st)
                else:
                    with c.transaction():
                        c.execute(sql_text)
            for p in ("admin", "u1", "u2", "u3"):
                c.execute("insert into principal(principal_id,display_name) values(%s,%s) on conflict do nothing", (p, p))
            c.execute("insert into acg_group(group_id,display_name) values('g1','g1')")
            c.execute("insert into principal_group(principal_id,group_id) values('u1','g1'),('u2','g1')")
            c.execute("insert into division(division_id,display_name,group_ids) values('d1','d1',array['g1'])")
            c.execute("insert into space(space_id,kind,name,created_by,division_id) values('s1','division','s1','admin','d1')")
            c.execute("insert into space(space_id,kind,name,created_by) values('s2','private','s2','admin')")

        mapping = {
            "monitors": ["automations.monitors"],
            "workflows": ["automations.workflows"],
            "playbooks": ["automations.playbooks"],
            "skills": ["automations.skills"],
            "sandbox_python": ["sandbox.python"],
            "office_deliverables": ["sandbox.office_deliverables"],
            "microsoft_teams": ["chat_bridges"],
            "memory": ["pinned_memory", "autonomous_memory"],
        }
        keys = [
            "automations", "automations.monitors", "automations.workflows",
            "sandbox", "sandbox.python", "chat_bridges", "pinned_memory", "autonomous_memory",
        ]
        scopes = [("global", "*"), ("division", "d1"), ("group", "g1"), ("space", "s1"), ("space", "s2"), ("user", "u1"), ("user", "u3")]
        contexts = [(u, s) for u in ("u1", "u2", "u3") for s in (None, "s1", "s2")]

        def _check_zero_leaks(seedrules, defaults):
            with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
                adm.execute(f"drop database if exists {work_db} with (force)")
                adm.execute(f"create database {work_db} template {tpl_db}")
            with psycopg.connect(f"{base}/{work_db}", autocommit=True, row_factory=dict_row) as c:
                for k, v in defaults.items():
                    c.execute("update feature_flag set default_enabled=%s where feature_key=%s", (v, k))
                for i, (k, sk, si, e) in enumerate(seedrules):
                    c.execute(
                        "insert into feature_flag_rule(rule_id,feature_key,scope_kind,scope_id,effect) values(%s,%s,%s,%s,%s)",
                        (f"r{i}", k, sk, si, e),
                    )
                old = {ctx: evaluate_features(c, ctx[0], space_id=ctx[1]) for ctx in contexts}
                with c.transaction():
                    c.execute(mig_0073)
                new = {ctx: evaluate_features(c, ctx[0], space_id=ctx[1]) for ctx in contexts}
            for ctx in contexts:
                for new_k, old_ks in mapping.items():
                    was_on = all(old[ctx][ok] for ok in old_ks)
                    is_on = new[ctx][new_k]
                    assert not (is_on and not was_on), f"LEAK on {new_k} for {ctx}: defaults={defaults}, rules={seedrules}"

        # Named cross-scope adversarial cases from Pass #2 audit
        for rules, defaults in (
            ([("automations", "space", "s1", "deny"), ("automations.monitors", "user", "u1", "allow")], {}),
            ([("automations", "group", "g1", "deny"), ("automations.workflows", "space", "s1", "allow")], {}),
            ([("sandbox", "user", "u1", "allow"), ("sandbox.python", "division", "d1", "deny")], {"sandbox": False}),
            ([("autonomous_memory", "global", "*", "deny"), ("pinned_memory", "space", "s1", "allow")], {}),
            ([("autonomous_memory", "division", "d1", "deny"), ("pinned_memory", "user", "u1", "allow")], {}),
        ):
            _check_zero_leaks(rules, defaults)

        # 30 seeded random rule sets
        rng = random.Random(42)
        for _ in range(30):
            defs = {k: rng.random() > 0.25 for k in keys}
            rules = [(k, *s, rng.choice(["allow", "deny"])) for k in keys for s in scopes if rng.random() < 0.14]
            _check_zero_leaks(rules, defs)

        # H1 (default_enabled=false & global deny on sub-features) + High #3 (timed disable vs permanent disable)
        with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
            adm.execute(f"drop database if exists {work_db} with (force)")
            adm.execute(f"create database {work_db} template {tpl_db}")
        with psycopg.connect(f"{base}/{work_db}", autocommit=True, row_factory=dict_row) as c:
            c.execute(
                """
                insert into feature_flag (feature_key, parent_key, category, display_name, default_enabled)
                values
                  ('calculators', null, 'workspaces', 'Calculators', true),
                  ('calculators.agents', 'calculators', 'workspaces', 'Calc agents', false),
                  ('platform_tools', null, 'ai_controls', 'Platform tools', true),
                  ('platform_tools.post_to_room', 'platform_tools', 'ai_controls', 'Post to room', true)
                on conflict (feature_key) do update set default_enabled = excluded.default_enabled
                """
            )
            c.execute(
                "insert into feature_flag_rule(rule_id,feature_key,scope_kind,scope_id,effect) values('r_pt','platform_tools.post_to_room','global','*','deny')"
            )
            # Parent scoped allow MUST NOT re-enable a default-off sub-feature (Pass #3 High)
            c.execute(
                "insert into feature_flag_rule(rule_id,feature_key,scope_kind,scope_id,effect) values('r_calc_allow','calculators','user','u1','allow')"
            )
            # Permanent off on monitors + temporary disable on automations; permanent off on pinned_memory + temporary disable on autonomous_memory;
            # plus temporary disable on calculators while calculators.agents is permanently off
            c.execute("update feature_flag set default_enabled = false where feature_key in ('automations', 'automations.monitors', 'pinned_memory', 'autonomous_memory')")
            c.execute(
                """
                insert into feature_change_request
                  (request_id, feature_key, action, desired_state, prior_state, reason, requested_by, status,
                   expires_at, applied_at, applied_flag_version)
                values
                  ('fcr_auto_tmp', 'automations', 'disable', '{}'::jsonb, '{"default_enabled":true}'::jsonb,
                   'temp', 'admin', 'applied', now() + interval '1 hour', now(), 1),
                  ('fcr_amem_tmp', 'autonomous_memory', 'disable', '{}'::jsonb, '{"default_enabled":true}'::jsonb,
                   'temp', 'admin', 'applied', now() + interval '1 hour', now(), 1),
                  ('fcr_calc_tmp', 'calculators', 'disable', '{}'::jsonb, '{"default_enabled":true}'::jsonb,
                   'temp', 'admin', 'applied', now() + interval '1 hour', now(), 1)
                """
            )
            with c.transaction():
                c.execute(mig_0073)
            ev = evaluate_features(c, "u1")
            assert ev["calculators"] is False
            assert ev["platform_tools"] is False
            # Neither monitors, memory, nor calculators may have an active un-reverted disable request that would flip them back ON!
            for fk in ("monitors", "memory", "calculators"):
                live = c.execute(
                    "select 1 from feature_change_request where feature_key = %s and action = 'disable' and status = 'applied' and reverted_at is null",
                    (fk,),
                ).fetchone()
                assert live is None, f"unexpected live timed disable on {fk}"
    finally:
        with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
            adm.execute(f"drop database if exists {work_db} with (force)")
            adm.execute(f"drop database if exists {tpl_db} with (force)")
