"""Migrations 0051 to 0062 on a database that already has data: every row of the tables they fold or drop arrives
where it now lives, nothing has to be encrypted again, and no reader of events is given anything a second time."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from importlib import resources

import psycopg
import pytest
from psycopg.rows import dict_row

BASE = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
DB = "conclave_core_test_upgrade"

GONE = (
    "audit_cursor", "provider_secret", "connector_secret", "connector_user_secret", "event_source_secret",
    "file_source_sign_in", "access_role_member", "notification_preference", "morning_brief", "approval_wake",
    "question_wake", "space_verification", "run_stop", "chat_task", "workflow_trigger_batch", "claim_acceptance",
    "approval_delivery_report", "room_keeping", "feature_flag_settings", "spend_cap", "chat_connection",
    "bridge_nonce", "chat_event_seen", "notification_unsubscribe", "chat_link_request", "file_source_pending",
    "bus_event",
)  # fmt: skip
NEW = ("encrypted_secret", "run_wake", "replay_guard", "ephemeral_token", "principal_barrier")
READERS = ("notifications", "monitors", "verification", "launch-outcomes")
BUS: dict = {}


def _apply_up_to(url: str, last: str) -> None:
    """What ``conclave_db.apply_migrations`` does, stopping after the file that starts with ``last``."""
    files = sorted(
        (
            f
            for f in resources.files("conclave_db").joinpath("migrations").iterdir()
            if f.name.endswith(".sql")
        ),
        key=lambda f: f.name,
    )
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(
            "create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())"
        )
        for f in files:
            if f.name[:4] > last:
                break
            with conn.transaction():
                conn.execute(f.read_text())
                conn.execute("insert into schema_migration (name) values (%s)", (f.name,))


def _utc(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def _seal(tag: str, secret: str) -> tuple[bytes, bytes]:
    from session_svc.config.secrets.encryption import _encrypt_provider_secret

    return _encrypt_provider_secret(tag, secret)


def _open(tag: str, row: dict) -> str:
    from session_svc.config.secrets.encryption import _decrypt_provider_secret

    return _decrypt_provider_secret(tag, row["ciphertext"], row["nonce"])


@pytest.fixture(scope="module")
def upgraded():
    """A database at 0050 with a row in every table that is about to go, then brought up to date."""
    from conclave_db import apply_migrations

    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
        conn.execute(f"drop database if exists {DB} with (force)")
        conn.execute(f"create database {DB}")
    url = f"{BASE}/{DB}"
    _apply_up_to(url, "0050")
    with psycopg.connect(url, row_factory=dict_row) as conn:
        _seed(conn)
        before = conn.execute("select max(version) as v from platform_config").fetchone()["v"]
    _seed_bus(url)
    applied = apply_migrations(url)
    assert [name[:4] for name in applied] == [f"{n:04d}" for n in range(51, 84)]
    assert apply_migrations(url) == []
    with psycopg.connect(url, row_factory=dict_row) as conn:
        yield conn, before
    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
        conn.execute(f"drop database if exists {DB} with (force)")


def _seed(conn) -> None:
    x = conn.execute
    x("insert into acg_group (group_id, display_name) values ('up_g', 'Up')")
    x(
        "insert into principal (principal_id, display_name, barrier, is_compliance) values ('up_ann', 'Ann', 'private', true), ('up_bob', 'Bob', null, false)"
    )
    x(
        "insert into principal (principal_id, display_name, can_act, is_service) values ('up_svc', 'Svc', false, true)"
    )
    x("insert into division (division_id, display_name) values ('up_div', 'Up division')")

    x("insert into connector_config (server_id, display_name) values ('up_conn', 'Up connector')")
    x(
        "insert into event_source (source_id, display_name, created_by) values ('up_src', 'Up source', 'up_ann')"
    )
    x(
        "insert into file_source (source_id, kind, name, updated_by, ciphertext, nonce) values ('up_fs', 'microsoft', 'Up files', 'up_ann', %s, %s)",
        _seal("file_source:up_fs", "app-secret"),
    )
    x(
        "insert into file_source (source_id, kind, name, updated_by, allowed_groups) values ('up_dir', 'folder', 'Up folder', 'up_ann', '{up_g}')"
    )
    x(
        "insert into provider_secret (provider, ciphertext, nonce, key_hint, updated_by) values ('openrouter', %s, %s, '…1234', 'up_ann')",
        _seal("openrouter", "sk-or-v1-abcdefghijklmnop1234"),
    )
    x(
        "insert into connector_secret (server_id, ciphertext, nonce, key_hint, updated_by) values ('up_conn', %s, %s, 'configured', 'up_ann')",
        _seal("connector:up_conn", "bearer-1"),
    )
    x(
        """insert into connector_user_secret (server_id, principal_id, ciphertext, nonce, key_hint, expires_at)
           values ('up_conn', 'up_bob', %s, %s, 'configured', now() + interval '1 hour')""",
        _seal("connector_user:up_conn:up_bob", "bob-oauth"),
    )
    x(
        "insert into event_source_secret (source_id, ciphertext, nonce, key_hint, updated_by) values ('up_src', %s, %s, 'configured', 'up_ann')",
        _seal("event_source:up_src", "hmac-secret"),
    )
    x(
        "insert into file_source_sign_in (source_id, principal_id, account, ciphertext, nonce) values ('up_fs', 'up_bob', 'bob@firm', %s, %s)",
        _seal("file_source:up_fs:up_bob", '{"refresh_token":"bob-token"}'),
    )
    x(
        "insert into file_source_pending (state, source_id, principal_id, verifier) values ('up-state', 'up_fs', 'up_bob', 'up-verifier')"
    )
    x("insert into audit_cursor (stream, last_ts) values ('message', now())")

    x("insert into access_role (role_id, name, permissions) values ('up_role', 'Up role', '{spend.view}')")
    x(
        "insert into access_role_member (principal_id, role_id, scope_id, granted_by) values ('up_bob', 'up_role', 'up_div', 'up_ann')"
    )
    x(
        "insert into access_role_member (principal_id, role_id, scope_id, granted_by) values ('up_svc', 'up_role', '*', 'up_ann')"
    )

    x("insert into user_preference (principal_id, theme) values ('up_bob', 'dark')")
    x(
        """insert into notification_preference (principal_id, channels, time_zone, quiet_enabled, brief_enabled, brief_days,
                                               brief_channels, brief_when_empty, next_brief_at)
           values ('up_bob', '{"mentions": {"email": true}}', 'Europe/Berlin', true, true, '{1,2,3}', '{email}', 'none',
                   '2026-12-29 07:00+00'),
                  ('up_ann', '{}', 'UTC', false, false, '{1}', '{}', 'short', null)"""
    )
    x(
        """insert into morning_brief (brief_id, principal_id, for_date, created_at) values
             ('up_brf1', 'up_bob', '2026-12-24', '2026-12-24 07:00+00'),
             ('up_brf2', 'up_bob', '2026-12-25', '2026-12-25 07:00+00'),
             ('up_brf3', 'up_bob', '2026-12-28', '2026-12-28 07:00+00')"""
    )
    x(
        """insert into notification (notification_id, principal_id, kind, title, source, dedupe_key)
           values ('up_ntf', 'up_bob', 'brief', 'Your morning brief', '{"brief_id": "up_brf3"}', 'brief:2026-12-28')"""
    )
    x(
        """insert into notification_delivery (delivery_id, kind, channel, principal_id, brief_id, status)
           values ('up_ndl1', 'brief', 'email', 'up_bob', 'up_brf3', 'queued'),
                  ('up_ndl2', 'brief', 'email', 'up_bob', 'up_brf2', 'sent')"""
    )
    x(
        "insert into notification_unsubscribe (token_hash, principal_id, what) values ('up-unsub-hash', 'up_bob', 'brief')"
    )

    x(
        "insert into space (space_id, kind, name, created_by, division_id) values ('up_room', 'division', 'Up room', 'up_ann', 'up_div')"
    )
    x(
        "insert into space (space_id, kind, name, created_by) values ('up_plain', 'private', 'Plain', 'up_ann')"
    )
    x(
        """insert into epoch (space_id, epoch, participants, audience, permitted_label_ids, plabels_hash)
           values ('up_room', 1, '{up_ann}', '{}', '{}', 'h')"""
    )
    x("insert into agent_definition (role, version, tools) values ('up_lead', 1, '{}')")
    x(
        """insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, root_task_id, scope, status)
           values ('up_task', 'up_room', 1, 'up_ann', 'up_lead', 1, 'up_task', '{}', 'running'),
                  ('up_stopped', 'up_room', 1, 'up_ann', 'up_lead', 1, 'up_stopped', '{}', 'cancelled')"""
    )
    x(
        "insert into message (message_id, space_id, epoch, author, kind, body) values ('up_msg', 'up_room', 1, 'up_ann', 'question', '{}')"
    )
    x(
        """insert into approval (approval_id, task_id, approver, tool, args_digest, summary, status)
           values ('up_apr', 'up_task', 'up_ann', 'actions.email_send', 'dig', '{}', 'approved')"""
    )
    x("insert into approval_wake (approval_id, attempts) values ('up_apr', 3)")
    x(
        "insert into approval_delivery_report (outbox_id, approval_id, status, reason) values ('up_out', 'up_apr', 'blocked', 'held back')"
    )
    x(
        """insert into agent_question (question_id, task_id, call_id, space_id, epoch, message_id, kind, spec, expires_at, status)
           values ('up_q', 'up_task', 'call', 'up_room', 1, 'up_msg', 'yes_no', '{}', now() + interval '1 day', 'answered')"""
    )
    x("insert into question_wake (question_id, attempts) values ('up_q', 7)")
    x("insert into space_verification (space_id, mode, changed_by) values ('up_room', 'required', 'up_ann')")
    x(
        "insert into run_stop (task_id, space_id, requested_by, stopped_by, reason) values ('up_stopped', 'up_room', 'up_ann', 'up_bob', 'It hangs.')"
    )
    x(
        """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, content_sha256)
           values ('up_chk', 'message', 'up_msg', 'up_room', 1, 'sha256:x')"""
    )
    x(
        """insert into content_claim (check_id, n, start_at, end_at, kind, text, verdict)
           values ('up_chk', 1, 0, 5, 'figure', 'Leverage is 4.7x', 'unsupported'), ('up_chk', 2, 6, 9, 'figure', '12%', 'supported')"""
    )
    x(
        "insert into claim_acceptance (acceptance_id, check_id, n, accepted_by, reason) values ('up_acc', 'up_chk', 1, 'up_ann', 'Confirmed by phone')"
    )

    x(
        """insert into channel_binding (binding_id, space_id, provider, external_channel_id, external_channel_name, signing_secret, created_by)
           values ('up_bind', 'up_room', 'slack', 'C1', 'deals', 's', 'up_ann')"""
    )
    x(
        "insert into chat_task (task_id, provider, conversation_id, thread_ref, binding_id) values ('up_task', 'slack', 'C1', 'ts-1', 'up_bind')"
    )
    x(
        "insert into chat_connection (provider, workspace_id, workspace_name, bot_name, state, detail) values ('slack', 'T1', 'Firm', 'Conclave', 'ok', '')"
    )
    x(
        """insert into chat_link_request (token_hash, provider, workspace_id, external_user_id, external_name, principal_id,
                                         code_hash, tries, expires_at)
           values ('up-link-hash', 'slack', 'T1', 'U1', 'Bob', 'up_bob', 'up-code-hash', 2, now() + interval '10 minutes')"""
    )
    x("insert into chat_event_seen (provider, event_id) values ('slack', 'Ev1')")
    x("insert into bridge_nonce (binding_id, sig_hash) values ('up_bind', 'up-sig')")

    x(
        "insert into workflow_agent (workflow_id, slug, name, scope, created_by) values ('up_wf', 'up-wf', 'Up workflow', 'user', 'up_ann')"
    )
    x(
        "insert into workflow_trigger (trigger_id, workflow_id, kind) values ('up_trg', 'up_wf', 'event'), ('up_idle', 'up_wf', 'event')"
    )
    x(
        """insert into workflow_trigger_batch (trigger_id, event_ids, max_chain_depth, untrusted, attempts, due_at)
           values ('up_trg', '{bev_1,bev_2}', 2, true, 4, '2026-12-28 09:00+00')"""
    )

    x("update room_keeping set keep_days = 400, updated_by = 'up_ann'")
    x("update feature_flag_settings set private_room_policy = 'intersection', updated_by = 'up_ann'")
    x(
        "insert into spend_cap (scope_id, monthly_usd, updated_by) values ('*', 5000.50, 'up_ann'), ('up_div', 750, 'up_ann')"
    )


def _seed_bus(url: str) -> None:
    """Events as a live database has them: some that every reader has read and the copying job has copied, one whose
    original is long removed, some from outside, a finished workflow, two that no trigger was tried on yet, and one
    event that nobody has read so far."""
    with psycopg.connect(url, autocommit=True, row_factory=dict_row) as conn:
        x = conn.execute

        def happened(kind: str, ref: str, at: str, /, **more) -> int:
            return x(
                """insert into domain_event (kind, space_id, epoch, actor, ref_id, payload, created_at)
                   values (%s, 'up_room', 1, 'up_ann', %s, %s, %s) returning event_id""",
                (kind, ref, json.dumps(more), at),
            ).fetchone()["event_id"]

        def copied(
            bus_id: str,
            event_type: str,
            event_id: int,
            ref: str,
            at: str,
            /,
            *,
            dispatched: bool = True,
            **more,
        ) -> None:
            x(
                """insert into bus_event (bus_event_id, source_id, event_type, subject_ref, space_id, epoch, principal_id, payload,
                                          trust_level, idempotency_key, dispatched, occurred_at, received_at)
                   values (%s, 'internal', %s, %s, 'up_room', 1, 'up_ann', %s, 'internal_verified', %s, %s, %s, %s)""",
                (
                    bus_id,
                    event_type,
                    ref,
                    json.dumps({"ref_id": ref, "actor": "up_ann", "epoch": 1, **more}),
                    f"dom:{event_id}",
                    dispatched,
                    at,
                    at,
                ),
            )

        with conn.transaction():
            read_at = x("select pg_current_xact_id()::text as x").fetchone()["x"]
            uploaded = happened("file.uploaded", "up_file", "2026-12-20 10:00+00", name="deck.pdf")
            changed = happened("data.changed", "up_table", "2026-12-20 10:01+00")
            happened("comment.created", "up_comment", "2026-12-20 10:02+00")
            copied(
                "bev_up_file",
                "room.file_uploaded",
                uploaded,
                "up_file",
                "2026-12-20 10:00+00",
                name="deck.pdf",
            )
            copied(
                "bev_up_table", "data.changed", changed, "up_table", "2026-12-20 10:01+00", dispatched=False
            )
            copied(
                "bev_up_gone",
                "room.message_posted",
                999001,
                "up_msg_gone",
                "2026-11-01 08:00+00",
                kind="question",
            )
            x(
                """insert into bus_event (bus_event_id, source_id, event_type, subject_ref, space_id, epoch, principal_id, label_ids,
                                          payload, trust_level, idempotency_key, causation_id, chain_depth, dispatched,
                                          occurred_at, received_at)
                   values
                     ('bev_up_hook', 'up_src', 'deal.signed', 'deal-7', 'up_room', 1, 'up_bob', '{}', '{"deal": {"name": "Titan"}}',
                      'external_untrusted', 'evt-7', '', 0, true, '2026-11-02 08:00+00', '2026-11-02 08:00:05+00'),
                     ('bev_up_hook_new', 'up_src', 'task.finished', 'deal-8', null, null, null, '{}', '{}',
                      'external_untrusted', 'evt-8', '', 0, false, '2026-12-20 11:00+00', '2026-12-20 11:00:05+00'),
                     ('bev_up_agent', 'agent', 'memo.ready', 'memo-1', 'up_room', 1, 'up_bob', '{7}', '{"pages": 3}',
                      'external_untrusted', '', 'wf:up_wf:up_task', 2, true, '2026-12-19 08:00+00', '2026-12-19 08:00:01+00'),
                     ('bev_up_done', 'internal', 'workflow.completed', 'up-wf', 'up_room', 1, null, '{7}',
                      '{"workflow_id": "up_wf", "run_id": "up_run", "summary": "Done."}',
                      'internal_verified', 'wfr_done:up_run', 'wf:up_wf:up_task', 1, true, '2026-12-19 09:00+00', '2026-12-19 09:00+00')"""
            )
            last = x("select max(event_id) as m from domain_event").fetchone()["m"]
        for reader in (*READERS, "event-bus-bridge"):
            x(
                "insert into domain_event_cursor (consumer, last_txid, last_event) values (%s, %s::xid8, %s)",
                (reader, read_at, last),
            )
        with conn.transaction():
            late = happened("message.posted", "up_msg_late", "2026-12-28 08:00+00", kind="question")
        BUS.update(
            read_at=(read_at, last),
            late=late,
            uploaded=uploaded,
            changed=changed,
            legacy={r["bus_event_id"]: r for r in x("select * from bus_event").fetchall()},
            events=x("select count(*) as n from domain_event").fetchone()["n"],
        )


def _the_service_may(conn) -> dict:
    """What `conclave_core` may change in the two tables that are otherwise only added to (0061, 0062)."""
    may = {
        table: {
            r["column_name"]
            for r in conn.execute(
                """select column_name from information_schema.columns
                   where table_schema = 'public' and table_name = %s
                     and has_column_privilege('conclave_core', format('public.%%I', table_name)::regclass, column_name, 'UPDATE')""",
                (table,),
            ).fetchall()
        }
        for table in ("domain_event", "monitor_reading")
    }
    for table, privilege in (
        ("domain_event", "UPDATE"),
        ("monitor_reading", "UPDATE"),
        ("monitor_reading", "DELETE"),
        ("monitor_reading", "TRUNCATE"),
        ("domain_event", "DELETE"),
        ("domain_event", "INSERT"),
    ):
        may[f"{table} {privilege}"] = conn.execute(
            "select has_table_privilege('conclave_core', %s, %s) as p", (table, privilege)
        ).fetchone()["p"]
    may["audited"] = conn.execute(
        "select pg_get_triggerdef(oid) as d from pg_trigger where tgrelid = 'monitor_reading'::regclass and tgname = 'trg_audit_monitor_reading'"
    ).fetchone()["d"]
    return may


SERVICE_MAY = {
    "domain_event": {"bus_event_id"},
    "monitor_reading": {"kind", "value", "step", "currency", "shown", "how"},
    "domain_event UPDATE": False,
    "monitor_reading UPDATE": False,
    "monitor_reading DELETE": False,
    "monitor_reading TRUNCATE": False,
    "domain_event DELETE": True,
    "domain_event INSERT": True,
}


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


def test_the_adapters_report_is_on_the_channel_and_is_not_audited(upgraded):
    conn, _ = upgraded
    slack = conn.execute("select * from notification_channel where channel = 'slack'").fetchone()
    assert (slack["workspace_id"], slack["workspace_name"], slack["bot_name"], slack["conn_state"]) == (
        "T1",
        "Firm",
        "Conclave",
        "ok",
    )
    assert slack["conn_seen_at"] is not None
    teams = conn.execute(
        "select conn_state, conn_seen_at from notification_channel where channel = 'teams'"
    ).fetchone()
    assert (teams["conn_state"], teams["conn_seen_at"]) == (None, None)

    def audited() -> int:
        return conn.execute(
            "select count(*) as n from audit_event where stream = 'notification_channel'"
        ).fetchone()["n"]

    n = audited()
    conn.execute(
        "update notification_channel set conn_seen_at = now(), conn_detail = 'still here', bot_name = 'Bot' where channel = 'slack'"
    )
    assert audited() == n
    conn.execute("update notification_channel set allow_body = true where channel = 'slack'")
    assert audited() == n + 1
    conn.execute(
        "update notification_channel set allow_body = true, conn_seen_at = now() where channel = 'slack'"
    )
    assert audited() == n + 1
    conn.rollback()


def test_every_bus_event_is_an_event_of_the_one_stream_and_reads_as_before(upgraded):
    from session_svc.automation.event_bus.bus_events import bus_events_by_id

    conn, _ = upgraded
    legacy = BUS["legacy"]
    now = {e["bus_event_id"]: e for e in bus_events_by_id(conn, list(legacy))}
    assert set(now) == set(legacy) and len(legacy) == 7
    same = ("source_id", "event_type", "subject_ref", "space_id", "epoch", "principal_id", "label_ids", "payload", "trust_level",
            "idempotency_key", "causation_id", "chain_depth", "occurred_at")  # fmt: skip
    for bus_id, was in legacy.items():
        assert {k: now[bus_id][k] for k in same} == {k: was[k] for k in same}, bus_id
        if not was["idempotency_key"].startswith("dom:"):
            assert now[bus_id]["received_at"] == was["received_at"], bus_id
        assert now[bus_id]["dispatched"] is was["dispatched"], bus_id
    rows = {
        r["bus_event_id"]: r
        for r in conn.execute(
            "select *, txid::text as tx from domain_event where bus_event_id is not null"
        ).fetchall()
    }
    assert (rows["bev_up_file"]["event_id"], rows["bev_up_table"]["event_id"]) == (
        BUS["uploaded"],
        BUS["changed"],
    )
    assert rows["bev_up_file"]["tx"] == BUS["read_at"][0] and rows["bev_up_file"]["kind"] == "file.uploaded"
    assert (rows["bev_up_gone"]["event_id"], rows["bev_up_gone"]["kind"], rows["bev_up_gone"]["ref_id"]) == (
        999001,
        "message.posted",
        "up_msg_gone",
    )
    carried = {"bev_up_gone", "bev_up_hook", "bev_up_hook_new", "bev_up_agent", "bev_up_done"}
    assert {b for b, r in rows.items() if r["tx"] == "0"} == carried
    assert conn.execute("select count(*) as n from domain_event").fetchone()["n"] == BUS["events"] + len(
        carried
    )
    assert {
        (r["kind"], r["source_id"], r["bus_event_type"])
        for b, r in rows.items()
        if r["source_id"] != "internal"
    } == {
        ("bus.external", "up_src", "deal.signed"),
        ("bus.external", "up_src", "task.finished"),
        ("bus.external", "agent", "memo.ready"),
    }
    assert (
        rows["bev_up_done"]["kind"],
        rows["bev_up_done"]["source_id"],
        rows["bev_up_done"]["bus_event_type"],
    ) == ("workflow.completed", "internal", "")
    assert (
        conn.execute(
            "select count(*) as n from domain_event where bus_event_id is null and trust_level <> 'internal_verified'"
        ).fetchone()["n"]
        == 0
    )
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values ('up_msg_new', 'up_room', 1, 'up_ann', 'question', '{}')"
    )
    conn.execute("insert into domain_event (kind, ref_id) values ('test.silent', 'up_silent')")
    trust = {
        r["ref_id"]: (r["source_id"], r["trust_level"])
        for r in conn.execute(
            "select * from domain_event where ref_id in ('up_msg_new', 'up_silent')"
        ).fetchall()
    }
    assert trust == {
        "up_msg_new": ("internal", "internal_verified"),
        "up_silent": ("internal", "external_untrusted"),
    }
    conn.rollback()


def test_no_reader_of_events_is_given_anything_twice(upgraded):
    from session_svc.automation.event_bus.dispatching import DISPATCHER
    from session_svc.automation.event_bus.matching import _BUS_VISIBLE_KINDS
    from session_svc.automation.events import draining, pruning

    conn, _ = upgraded
    cursors = {
        r["consumer"]: (r["tx"], r["last_event"])
        for r in conn.execute("select *, last_txid::text as tx from domain_event_cursor").fetchall()
    }
    assert cursors == {reader: BUS["read_at"] for reader in (*READERS, DISPATCHER)}
    for reader in READERS:
        assert [e["event_id"] for e in draining.drain(conn, reader, include_external=True)] == [
            BUS["late"]
        ], reader
        assert draining.drain(conn, reader, include_external=True) == []
    got: list[dict] = []
    assert (
        draining.consume(
            conn, DISPATCHER, lambda c, e: got.append(e), kinds=_BUS_VISIBLE_KINDS, include_external=True
        )
        == 3
    )
    assert sorted((e["bus_event_id"] or "", e["event_id"] == BUS["late"]) for e in got) == [
        ("", True),
        ("bev_up_hook_new", False),
        ("bev_up_table", False),
    ]
    assert (
        draining.consume(
            conn, DISPATCHER, lambda c, e: got.append(e), kinds=_BUS_VISIBLE_KINDS, include_external=True
        )
        == 0
    )
    assert not conn.execute("select 1 from domain_event_failure").fetchone()
    conn.execute("update domain_event set created_at = now() - interval '40 days'")
    pruning.prune(conn)
    left = {
        r["ref_id"] or r["bus_event_id"]
        for r in conn.execute("select ref_id, bus_event_id from domain_event").fetchall()
    }
    assert left == {
        "up_file",
        "up_table",
        "up_msg_gone",
        "bev_up_hook",
        "bev_up_hook_new",
        "bev_up_agent",
        "bev_up_done",
    }
    conn.rollback()


def test_new_events_are_numbered_past_every_number_that_was_put_back(upgraded):
    """0061 puts an event that was removed back under its old number, which may lie far ahead of the sequence."""
    conn, _ = upgraded
    x = conn.execute

    def sequence() -> tuple[int, bool]:
        at = x("select last_value, is_called from domain_event_event_id_seq").fetchone()
        return at["last_value"], at["is_called"]

    def top() -> int:
        return x("select max(event_id) as m from domain_event").fetchone()["m"]

    def harden() -> None:
        x(resources.files("conclave_db").joinpath("migrations", "0062_baseline_hardening.sql").read_text())

    start = sequence()
    try:
        assert start[0] >= top() > 999001 and start[1]
        others = x("select count(*) as n from domain_event where event_id > 999001").fetchone()["n"]
        assert others == 4, "everything else that was carried over"
        assert (
            x("insert into domain_event (kind) values ('test.next') returning event_id").fetchone()[
                "event_id"
            ]
            == start[0] + 1
        )
        conn.rollback()

        x("select setval('domain_event_event_id_seq', 7)")
        x(
            "insert into domain_event (event_id, kind, ref_id, trust_level) values (5000000, 'message.posted', 'up_far', 'internal_verified')"
        )
        harden()
        assert sequence() == (5000000, True)
        assert (
            x("insert into domain_event (kind) values ('test.next') returning event_id").fetchone()[
                "event_id"
            ]
            == 5000001
        )
        harden()
        assert sequence() == (5000001, True)
        x("select setval('domain_event_event_id_seq', 6000000)")
        harden()
        assert sequence() == (6000000, True)
        x("delete from domain_event")
        x("select setval('domain_event_event_id_seq', 1, false)")
        harden()
        assert sequence() == (1, False)
        x("insert into domain_event (event_id, kind) values (1, 'test.first')")
        harden()
        assert sequence() == (1, True)
        assert (
            x("insert into domain_event (kind) values ('test.next') returning event_id").fetchone()[
                "event_id"
            ]
            == 2
        )
    finally:
        conn.rollback()
        x("select setval('domain_event_event_id_seq', %s, %s)", start)
        conn.commit()
    assert sequence() == start and start[0] >= top()
    conn.rollback()


def test_the_service_may_change_the_same_few_columns_however_the_database_came_to_be(upgraded, apps):
    conn, _ = upgraded
    was_upgraded = _the_service_may(conn)
    conn.rollback()
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as fresh:
        was_new = _the_service_may(fresh)
    assert was_upgraded == was_new
    assert "AFTER INSERT OR UPDATE ON" in was_new.pop("audited")
    assert was_new == SERVICE_MAY


def test_a_fresh_database_gets_the_same_tables(apps):
    """The other way in: every migration on an empty database, which is what the rest of the suite runs on."""
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        tables = {
            r["table_name"]
            for r in conn.execute(
                """select table_name from information_schema.tables
                   where table_schema = 'public' and table_type = 'BASE TABLE' and table_name <> 'schema_migration'"""
            ).fetchall()
        }
        assert not tables & set(GONE) and set(NEW) <= tables and len(tables) == 116
        views = [
            r["table_name"]
            for r in conn.execute(
                "select table_name from information_schema.views where table_schema = 'public'"
            ).fetchall()
        ]
        assert sorted(views) == ["principal_permission", "role_holder"]
        assert not conn.execute(
            "select 1 from domain_event_cursor where consumer = 'event-bus-bridge' or last_txid = '0'::xid8"
        ).fetchone()
        first = conn.execute("select * from platform_config order by version limit 1").fetchone()
        assert (
            first["room_keep_days"],
            first["feature_private_room_policy"],
            first["firm_monthly_spend_cap_usd"],
        ) == (None, "acting_user", None)
        assert json.dumps(first["reason"]) == '"initial defaults"'


@pytest.mark.parametrize(
    ("key", "on"), [("verification.answers", False), ("pages.store", True), ("pages.libraries", True)]
)
def test_how_a_part_of_a_feature_starts_and_the_catalogue_agrees_with_the_migration(upgraded, key, on):
    from session_svc.features.catalog import CATALOG_BY_KEY

    conn, _ = upgraded
    row = conn.execute("select * from feature_flag where feature_key = %s", (key,)).fetchone()
    spec = CATALOG_BY_KEY[key]
    assert row["default_enabled"] is spec.default_enabled is on
    assert (row["parent_key"], row["category"], row["display_name"], row["description"]) == (
        spec.parent_key,
        spec.category,
        spec.display_name,
        spec.description,
    )
