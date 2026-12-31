from datetime import UTC, datetime, timedelta

from tests.features.flags.helpers import P, _sql


def _open_work(core) -> dict[str, str]:
    return {
        w["id"]: w["rev"]
        for w in core.get("/v1/supervised").raise_for_status().json()
        if w["kind"] == "feature"
    }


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
            "actor": P + "plat",
            "feature_key": "calculators",
            "action": "set_rule",
            "scope_kind": "user",
            "scope_id": P + "ben",
            "effect": "allow",
            "expires_at": (soon + timedelta(hours=1)).isoformat(),
            "scheduled_for": soon.isoformat(),
        },
    )
    assert asked.status_code == 201, asked.text
    rid = asked.json()["request"]["request_id"]
    assert _open_work(core)[rid] == "pending:0"
    core.post(
        f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "owner", "allow": True}
    ).raise_for_status()
    assert _open_work(core)[rid] == "pending:1"
    core.post(
        f"/v1/feature-requests/{rid}/decide", json={"principal_id": P + "comp", "allow": True}
    ).raise_for_status()
    assert _open_work(core)[rid] == "scheduled:2"
    assert core.post(f"/v1/feature-requests/{rid}/apply").json()["status"] == "applied"
    assert _open_work(core)[rid] == "applied:2"
    core.post(f"/v1/feature-requests/{rid}/revert").raise_for_status()
    assert rid not in _open_work(core)
    told = _sql(
        "select kind from notification where principal_id = %s and source->>'feature_request_id' = %s",
        P + "plat",
        rid,
    )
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
    assert (
        r.status_code == 200
        and r.json()["status"] == "cancelled"
        and "newer emergency kill" in r.json()["decision_reason"]
    )
    assert "freq_late" not in _open_work(core)
    assert (
        _sql("select kill_switched from feature_flag where feature_key = 'data_rooms'")[0]["kill_switched"]
        is True
    )
    told = _sql(
        "select title from notification where principal_id = %s and source->>'feature_request_id' = 'freq_late'",
        P + "plat",
    )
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
    late = core.post(
        "/v1/feature-requests/freq_overdue/decide", json={"principal_id": P + "super", "allow": True}
    )
    assert late.status_code == 409 and "is over" in late.json()["detail"]
    assert (
        _sql("select status from feature_change_request where request_id = 'freq_overdue'")[0]["status"]
        == "expired"
    )
    assert (
        _sql("select default_enabled from feature_flag where feature_key = 'digest'")[0]["default_enabled"]
        is True
    )


def test_rules_that_ran_out_are_removed(core):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    _sql(
        """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, expires_at, created_by)
           values ('ffr_old', 'diagrams', 'group', %s, 'allow', now() - interval '1 minute', 'system')""",
        P + "pilot",
    )
    assert run_job(db, "feature-rules-prune") == 1
    assert not _sql("select 1 from feature_flag_rule where rule_id = 'ffr_old'")
