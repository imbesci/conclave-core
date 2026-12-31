from __future__ import annotations

from datetime import UTC, datetime

import psycopg
import pytest

from tests.database.upgrade.helpers import GONE, NEW


def _utc(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def _open(tag: str, row: dict) -> str:
    from session_svc.config.secrets.encryption import _decrypt_provider_secret

    return _decrypt_provider_secret(tag, row["ciphertext"], row["nonce"])


def test_the_tables_are_gone_and_98_remain(upgraded):
    conn, _ = upgraded
    tables = {
        r["table_name"]
        for r in conn.execute(
            """select table_name from information_schema.tables
               where table_schema = 'public' and table_type = 'BASE TABLE' and table_name <> 'schema_migration'"""
        ).fetchall()
    }
    assert not tables & set(GONE) and set(NEW) <= tables and len(tables) == 116
    barriers = conn.execute(
        "select principal_id, barrier from principal_barrier order by principal_id, barrier"
    ).fetchall()
    assert barriers == [{"principal_id": "up_ann", "barrier": "private"}]
    views = [
        r["table_name"]
        for r in conn.execute(
            "select table_name from information_schema.views where table_schema = 'public'"
        ).fetchall()
    ]
    assert sorted(views) == ["principal_permission", "role_holder"]
    columns = {
        (r["table_name"], r["column_name"])
        for r in conn.execute(
            "select table_name, column_name from information_schema.columns where table_schema = 'public'"
        ).fetchall()
    }
    assert not columns & {
        ("file_source", "ciphertext"),
        ("file_source", "nonce"),
        ("principal", "is_compliance"),
        ("notification_delivery", "brief_id"),
    }


def test_every_secret_still_opens_with_the_tag_it_was_sealed_with(upgraded):
    conn, _ = upgraded
    rows = {r["scope_kind"]: r for r in conn.execute("select * from encrypted_secret").fetchall()}
    assert set(rows) == {
        "provider",
        "connector",
        "connector_user",
        "event_source",
        "file_source",
        "file_source_user",
    }
    assert _open("openrouter", rows["provider"]) == "sk-or-v1-abcdefghijklmnop1234"
    assert (rows["provider"]["provider"], rows["provider"]["key_hint"], rows["provider"]["updated_by"]) == (
        "openrouter",
        "…1234",
        "up_ann",
    )
    assert _open("connector:up_conn", rows["connector"]) == "bearer-1"
    assert _open("connector_user:up_conn:up_bob", rows["connector_user"]) == "bob-oauth"
    assert (
        rows["connector_user"]["expires_at"] is not None
        and rows["connector_user"]["principal_id"] == "up_bob"
    )
    assert _open("event_source:up_src", rows["event_source"]) == "hmac-secret"
    assert _open("file_source:up_fs", rows["file_source"]) == "app-secret"
    assert _open("file_source:up_fs:up_bob", rows["file_source_user"]) == '{"refresh_token":"bob-token"}'
    assert rows["file_source_user"]["account"] == "bob@firm"
    for delete, left in (
        (
            "delete from connector_config where server_id = 'up_conn'",
            {"provider", "event_source", "file_source", "file_source_user"},
        ),
        (
            "delete from file_source where source_id = 'up_fs'",
            {"provider", "connector", "connector_user", "event_source"},
        ),
        ("delete from event_source where source_id = 'up_src'", set(rows) - {"event_source"}),
    ):
        with pytest.raises(psycopg.errors.RaiseException), conn.transaction():
            conn.execute(delete)
            assert {
                r["scope_kind"] for r in conn.execute("select scope_kind from encrypted_secret").fetchall()
            } == left
            conn.execute("do $$ begin raise exception 'undo'; end $$")
    conn.rollback()


def test_roles_are_all_in_principal_role_and_compliance_is_a_role(upgraded):
    conn, _ = upgraded
    held = {
        (r["principal_id"], r["role"], r["scope_id"], r["granted_by"])
        for r in conn.execute("select * from principal_role").fetchall()
    }
    assert held == {
        ("up_bob", "up_role", "up_div", "up_ann"),
        ("up_ann", "compliance_admin", "*", "migration"),
    }
    perms = {
        (r["principal_id"], r["permission"], r["scope_id"])
        for r in conn.execute("select * from principal_permission").fetchall()
    }
    assert ("up_bob", "spend.view", "up_div") in perms and ("up_ann", "audit.view", "*") in perms
    assert {
        (r["principal_id"], r["role_id"]) for r in conn.execute("select * from role_holder").fetchall()
    } == {
        ("up_bob", "up_role"),
        ("up_ann", "compliance_admin"),
    }
    with pytest.raises(psycopg.errors.RaiseException, match="cannot hold groups or roles"):
        conn.execute(
            "insert into principal_role (principal_id, role, scope_id) values ('up_svc', 'up_role', '*')"
        )
    conn.rollback()
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute("update principal set can_act = true where principal_id = 'up_svc'")
    conn.rollback()
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        conn.execute(
            "insert into principal_role (principal_id, role, scope_id) values ('up_bob', 'no_such_role', '*')"
        )
    conn.rollback()
    with pytest.raises(psycopg.errors.RaiseException), conn.transaction():
        conn.execute("delete from access_role where role_id = 'up_role'")
        assert not conn.execute("select 1 from principal_role where role = 'up_role'").fetchone()
        conn.execute("do $$ begin raise exception 'undo'; end $$")
    conn.rollback()


def test_preferences_briefs_and_their_deliveries_are_one_row_each(upgraded):
    conn, _ = upgraded
    bob = conn.execute("select * from user_preference where principal_id = 'up_bob'").fetchone()
    assert (bob["theme"], bob["notify_channels"], bob["time_zone"], bob["quiet_enabled"]) == (
        "dark",
        {"mentions": {"email": True}},
        "Europe/Berlin",
        True,
    )
    assert (bob["brief_enabled"], bob["brief_days"], bob["brief_channels"], bob["brief_when_empty"]) == (
        True,
        [1, 2, 3],
        ["email"],
        "none",
    )
    assert bob["next_brief_at"] == _utc("2026-12-29 07:00")
    assert bob["brief_last_for_date"].isoformat() == "2026-12-28"
    assert (bob["brief_last_sent_at"], bob["brief_prev_sent_at"]) == (
        _utc("2026-12-28 07:00"),
        _utc("2026-12-25 07:00"),
    )
    ann = conn.execute("select * from user_preference where principal_id = 'up_ann'").fetchone()
    assert (ann["theme"], ann["time_zone"], ann["brief_days"], ann["brief_last_for_date"]) == (
        "light",
        "UTC",
        [1],
        None,
    )
    sent = {r["delivery_id"]: r for r in conn.execute("select * from notification_delivery").fetchall()}
    assert sent["up_ndl1"]["notification_id"] == "up_ntf" and sent["up_ndl1"]["kind"] == "brief"
    assert sent["up_ndl2"]["notification_id"] is None
    assert not conn.execute(
        "select 1 from audit_event where stream = 'notification_delivery' and record_id = 'up_ndl2' and op = 'update'"
    ).fetchone()


def test_wakes_tokens_and_what_was_seen_before_are_carried_over(upgraded):
    conn, _ = upgraded
    wakes = {
        (r["kind"], r["ref_id"]): r["attempts"] for r in conn.execute("select * from run_wake").fetchall()
    }
    assert wakes == {("approval", "up_apr"): 3, ("question", "up_q"): 7}
    seen = {(r["scope"], r["key"]) for r in conn.execute("select * from replay_guard").fetchall()}
    assert seen == {("bridge:up_bind", "up-sig"), ("chat:slack", "Ev1")}
    tokens = {r["kind"]: r for r in conn.execute("select * from ephemeral_token").fetchall()}
    assert (tokens["notify_unsubscribe"]["token_key"], tokens["notify_unsubscribe"]["payload"]) == (
        "up-unsub-hash",
        {"what": "brief"},
    )
    link = tokens["chat_link"]
    assert (link["token_key"], link["lookup_key"], link["principal_id"], link["tries"]) == (
        "up-link-hash",
        "slack\nT1\nU1",
        "up_bob",
        2,
    )
    assert link["payload"] == {
        "provider": "slack",
        "workspace_id": "T1",
        "external_user_id": "U1",
        "external_name": "Bob",
        "code_hash": "up-code-hash",
    }
    pkce = tokens["file_source_pkce"]
    assert (pkce["token_key"], pkce["principal_id"], pkce["payload"]) == (
        "up-state",
        "up_bob",
        {"source_id": "up_fs", "verifier": "up-verifier"},
    )
    with pytest.raises(psycopg.errors.RaiseException), conn.transaction():
        conn.execute("delete from agent_question where question_id = 'up_q'")
        conn.execute("delete from approval where approval_id = 'up_apr'")
        assert not conn.execute("select 1 from run_wake").fetchone()
        conn.execute("do $$ begin raise exception 'undo'; end $$")
    conn.rollback()


def test_the_six_satellites_are_columns_now(upgraded):
    conn, _ = upgraded
    room = conn.execute("select * from space where space_id = 'up_room'").fetchone()
    assert (room["verification_mode"], room["verification_changed_by"]) == ("required", "up_ann") and room[
        "verification_changed_at"
    ]
    assert (
        conn.execute("select verification_mode from space where space_id = 'up_plain'").fetchone()[
            "verification_mode"
        ]
        == "off"
    )
    task = conn.execute("select * from task where task_id = 'up_task'").fetchone()
    assert (
        task["chat_provider"],
        task["chat_conversation_id"],
        task["chat_thread_ref"],
        task["chat_binding_id"],
    ) == ("slack", "C1", "ts-1", "up_bind")
    assert (
        conn.execute("select chat_provider from task where task_id = 'up_stopped'").fetchone()[
            "chat_provider"
        ]
        is None
    )
    trig = {r["trigger_id"]: r for r in conn.execute("select * from workflow_trigger").fetchall()}
    waiting = trig["up_trg"]
    assert (
        waiting["batch_event_ids"],
        waiting["batch_max_chain_depth"],
        waiting["batch_untrusted"],
        waiting["batch_attempts"],
    ) == (["bev_1", "bev_2"], 2, True, 4)
    assert waiting["batch_due_at"] == _utc("2026-12-28 09:00") and trig["up_idle"]["batch_due_at"] is None
    claims = {
        r["n"]: r for r in conn.execute("select * from content_claim where check_id = 'up_chk'").fetchall()
    }
    assert (claims[1]["accepted_by"], claims[1]["accepted_reason"]) == (
        "up_ann",
        "Confirmed by phone",
    ) and claims[1]["accepted_at"]
    assert (claims[2]["accepted_by"], claims[2]["accepted_reason"], claims[2]["accepted_at"]) == (
        None,
        "",
        None,
    )
    apr = conn.execute("select * from approval where approval_id = 'up_apr'").fetchone()
    assert (apr["delivery_outbox_id"], apr["delivery_status"], apr["delivery_reason"]) == (
        "up_out",
        "blocked",
        "held back",
    )
    assert apr["delivery_reported_at"]
    stopped = conn.execute(
        "select record from audit_event where stream = 'run_stop' and record_id = 'up_stopped'"
    ).fetchone()["record"]
    assert (stopped["stopped_by"], stopped["reason"]) == ("up_bob", "It hangs.")
    with pytest.raises(psycopg.errors.RestrictViolation):
        conn.execute(
            "update content_claim set accepted_reason = 'something else' where check_id = 'up_chk' and n = 1"
        )
    conn.rollback()
    conn.execute("update content_claim set note = 'seen' where check_id = 'up_chk' and n = 1")
    conn.rollback()


def test_the_firms_settings_are_the_next_version_of_the_platform_settings(upgraded):
    conn, before = upgraded
    versions = conn.execute("select * from platform_config order by version desc").fetchall()
    now, was = versions[0], versions[1]
    assert now["version"] > before == was["version"]
    assert (
        now["room_keep_days"],
        now["feature_private_room_policy"],
        float(now["firm_monthly_spend_cap_usd"]),
    ) == (400, "intersection", 5000.5)
    assert (was["room_keep_days"], was["feature_private_room_policy"], was["firm_monthly_spend_cap_usd"]) == (
        None,
        "acting_user",
        None,
    )
    skip = {
        "version",
        "created_at",
        "changed_by",
        "reason",
        "room_keep_days",
        "feature_private_room_policy",
        "firm_monthly_spend_cap_usd",
    }
    assert {k: v for k, v in now.items() if k not in skip} == {k: v for k, v in was.items() if k not in skip}
    assert (
        float(
            conn.execute(
                "select monthly_spend_cap_usd from division where division_id = 'up_div'"
            ).fetchone()["monthly_spend_cap_usd"]
        )
        == 750
    )
