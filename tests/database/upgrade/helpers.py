"""Migrations 0051 to 0062 on a database that already has data: every row of the tables they fold or drop arrives
where it now lives, nothing has to be encrypted again, and no reader of events is given anything a second time."""

from __future__ import annotations

import json
import os
from importlib import resources

import psycopg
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


def _seal(tag: str, secret: str) -> tuple[bytes, bytes]:
    from session_svc.config.secrets.encryption import _encrypt_provider_secret

    return _encrypt_provider_secret(tag, secret)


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
