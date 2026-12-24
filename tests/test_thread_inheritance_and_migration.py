"""Tests for Finding 4 (thread visibility inheritance across all inserts/events), Finding 10 (search_entry / past_authors),
and upgrading live origin/main (0001..0018) data through 0026_integration.sql."""

from __future__ import annotations

import json
import os
import pathlib
import uuid

import psycopg


def _tx():
    from session_svc.app import db

    return db.tx()


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _seed_group(s, gid: str) -> None:
    s.post("/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}).raise_for_status()


def _seed_user(s, pid: str, name: str, *, groups: list[str] | None = None) -> None:
    s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": name, "groups": groups or [], "barrier": "public"},
    ).raise_for_status()


def _intern_label(p, groups: list[str]) -> int:
    return p.post("/v1/labels:intern", json={"all_of": groups, "any_of": []}).json()["label_id"]


def _ensure_role(s, role: str) -> str:
    s.post(
        "/v1/agent-definitions",
        json={
            "role": role,
            "version": 1,
            "tools": [
                "room_files.*",
                "docs.*",
                "artifacts.*",
                "scenarios.*",
                "monitors.*",
                "actions.email_send",
            ],
            "description": f"test role {role}",
        },
    ).raise_for_status()
    return role


def test_prejoin_thread_approval_cards_stay_in_thread_and_hidden_from_late_joiner(apps):
    """Finding 4: Approval cards from both POST /v1/approvals and tool-gate belong in the thread
    (thread_root_id set, epoch clamped to root), staying hidden from late joiners while visible to thread participants."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_th_apr_{t}")
    alice, carol = f"alice_{t}", f"carol_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, carol, "Carol")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Thread Apr Room {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    m1 = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Pre-join confidential topic {t}"}},
    ).json()["message_id"]
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()

    t2 = s.post(
        "/v1/tasks",
        json={"space_id": room, "requested_by": alice, "agent_role": role, "thread_root_id": m1},
    ).json()["task_id"]
    secret_subject = f"SECRET_PREJOIN_SUBJECT_{t}"
    s.post(
        "/v1/approvals",
        json={
            "task_id": t2,
            "tool": "actions.email_send",
            "args_digest": f"sha256:thapr_{t}",
            "summary": {
                "action": "Send email",
                "to": [alice],
                "subject": secret_subject,
                "preview": f"SECRET_PREVIEW_{t}",
                "body": f"SECRET_BODY_{t}",
            },
        },
    ).raise_for_status()

    # Also test tool-gate approval creation path inside the same pre-join thread.
    gate_subject = f"SECRET_GATE_SUBJECT_{t}"
    r_gate = s.post(
        "/v1/tasks/check-tool-approval",
        json={
            "task_id": t2,
            "tool": "actions.email_send",
            "args": {"to": [alice], "subject": gate_subject, "body": f"SECRET_GATE_BODY_{t}"},
        },
    )
    assert r_gate.status_code == 200, r_gate.text

    # Carol's main feed sees neither approval card.
    carol_msgs = s.get(f"/v1/spaces/{room}/messages", params={"viewer": carol}).json()
    leaked = [
        m for m in carol_msgs if m["kind"] == "approval" or secret_subject in json.dumps(m) or gate_subject in json.dumps(m)
    ]
    assert not leaked, f"Late joiner Carol saw pre-join thread approval card in main feed: {leaked}"

    # Positive check: Alice sees the approval card inside thread m1, NOT cluttering the main feed.
    alice_main = s.get(f"/v1/spaces/{room}/messages", params={"viewer": alice}).json()
    assert not any(m["kind"] == "approval" for m in alice_main)
    alice_thread = s.get(f"/v1/spaces/{room}/messages", params={"viewer": alice, "thread_root_id": m1}).json()
    assert any(m["kind"] == "approval" and secret_subject in json.dumps(m) for m in alice_thread)


def test_prejoin_and_restricted_thread_pinned_memories_do_not_leak(apps):
    """Finding 4: Pinning a reply from a pre-join private thread or restricted-label thread inherits the
    thread root's epoch and labels, never leaking to late joiners or unentitled members."""
    s, p = apps["session"], apps["policy"]
    t = _tag()
    alice, bob, carol, dave = f"alice_{t}", f"bob_{t}", f"carol_{t}", f"dave_{t}"
    g_div = f"div_mem_{t}"
    g_sec = f"sec_mem_{t}"
    _seed_group(s, g_div)
    _seed_group(s, g_sec)
    _seed_user(s, alice, "Alice", groups=[g_div, g_sec])
    _seed_user(s, dave, "Dave", groups=[g_div, g_sec])
    _seed_user(s, bob, "Bob", groups=[g_div])
    _seed_user(s, carol, "Carol", groups=[g_div])
    _intern_label(p, [g_div])
    lbl_sec = _intern_label(p, [g_sec])

    # (a) Private room pre-join thread reply pinned by Alice -> hidden from late joiner Carol, visible to Alice.
    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Pin Priv {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    m1 = s.post(
        f"/v1/spaces/{priv}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Epoch 1 root {t}"}},
    ).json()["message_id"]
    s.post(f"/v1/spaces/{priv}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()
    m2 = s.post(
        f"/v1/spaces/{priv}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"PREJOIN_THREAD_SECRET_{t}"}, "thread_root_id": m1},
    ).json()["message_id"]
    r_pin = s.post(
        f"/v1/spaces/{priv}/memories",
        json={"created_by": alice, "source_message_id": m2, "pinned": True},
    )
    r_pin.raise_for_status()
    assert r_pin.json()["epoch"] == 1

    carol_mems = s.get(f"/v1/spaces/{priv}/memories", params={"viewer": carol}).json()
    alice_mems = s.get(f"/v1/spaces/{priv}/memories", params={"viewer": alice}).json()
    assert not any(f"PREJOIN_THREAD_SECRET_{t}" in m["body"] for m in carol_mems)
    assert any(f"PREJOIN_THREAD_SECRET_{t}" in m["body"] for m in alice_mems)

    # (b) Division room restricted-label thread reply -> reply inherits lbl_sec, hidden from Bob in messages & memories.
    div_sp = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": f"Pin Div {t}",
            "created_by": alice,
            "members": [alice, bob],
            "admission": [[g_div]],
        },
    ).json()["space_id"]
    sec_art = s.post(
        "/v1/artifacts",
        json={
            "space_id": div_sp,
            "epoch": 1,
            "label_ids": [lbl_sec],
            "uri": f"file:///tmp/sec-{t}.pdf",
            "kind": "pdf",
            "name": f"Sec_{t}.pdf",
        },
    ).json()["artifact_id"]
    dm1 = s.post(
        f"/v1/spaces/{div_sp}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Restricted root {t}"}, "artifact_ids": [sec_art]},
    ).json()["message_id"]
    dm2_resp = s.post(
        f"/v1/spaces/{div_sp}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"RESTRICTED_THREAD_SECRET_{t}"}, "thread_root_id": dm1},
    )
    dm2_resp.raise_for_status()
    assert lbl_sec in dm2_resp.json()["label_ids"]
    dm2 = dm2_resp.json()["message_id"]

    # Pinning a reply whose inherited label exceeds the division room's epoch scope is refused (403); Bob sees nothing.
    r_div_pin = s.post(
        f"/v1/spaces/{div_sp}/memories",
        json={"created_by": alice, "source_message_id": dm2, "pinned": True},
    )
    assert r_div_pin.status_code == 403
    bob_mems = s.get(f"/v1/spaces/{div_sp}/memories", params={"viewer": bob}).json()
    assert not any(f"RESTRICTED_THREAD_SECRET_{t}" in m["body"] for m in bob_mems)

    # (c) Private room with Alice & Dave both holding g_sec: pinned reply inherits lbl_sec, so when Dave loses g_sec he cannot read it.
    sec_priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Pin Sec Priv {t}", "created_by": alice, "members": [dave]},
    ).json()["space_id"]
    sp_art = s.post(
        "/v1/artifacts",
        json={
            "space_id": sec_priv,
            "epoch": 1,
            "label_ids": [lbl_sec],
            "uri": f"file:///tmp/spsec-{t}.pdf",
            "kind": "pdf",
            "name": f"SpSec_{t}.pdf",
        },
    ).json()["artifact_id"]
    sm1 = s.post(
        f"/v1/spaces/{sec_priv}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Sec priv root {t}"}, "artifact_ids": [sp_art]},
    ).json()["message_id"]
    sm2 = s.post(
        f"/v1/spaces/{sec_priv}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"SEC_PRIV_REPLY_{t}"}, "thread_root_id": sm1},
    ).json()["message_id"]
    r_sp_pin = s.post(
        f"/v1/spaces/{sec_priv}/memories",
        json={"created_by": alice, "source_message_id": sm2, "pinned": True},
    )
    r_sp_pin.raise_for_status()
    assert lbl_sec in r_sp_pin.json()["label_ids"]
    # Dave loses g_sec -> cannot read the pinned memory.
    s.post("/v1/entitlements/events", json={"principal_id": dave, "group_id": g_sec, "op": "remove"}).raise_for_status()
    dave_mems = s.get(f"/v1/spaces/{sec_priv}/memories", params={"viewer": dave}).json()
    assert not any(f"SEC_PRIV_REPLY_{t}" in m["body"] for m in dave_mems)


def test_prejoin_thread_artifacts_scenarios_monitors_and_resets_inherit_root_epoch(apps):
    """Finding 4: Artifacts (interactive & direct /v1/artifacts), calculators, agent-created monitors,
    monitor drafts, and Python resets inside a pre-join thread stay hidden from late joiner Carol
    while remaining visible to epoch-1 participant Alice."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_th_out_{t}")
    alice, carol = f"alice_{t}", f"carol_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, carol, "Carol")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Thread Out Room {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    m1 = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Pre-join root {t}"}},
    ).json()["message_id"]
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()

    t2 = s.post(
        "/v1/tasks",
        json={"space_id": room, "requested_by": alice, "agent_role": role, "thread_root_id": m1},
    ).json()["task_id"]

    # 1. Interactive artifact created by threaded task
    art = s.post(
        f"/v1/tasks/{t2}/artifacts",
        json={"title": f"Secret Prejoin Memo {t}", "render_mode": "markdown", "content": f"# Secret\nPre-join {t}"},
    ).json()
    # 2. Direct /v1/artifacts (sandbox export path) created by threaded task
    sbx_art = s.post(
        "/v1/artifacts",
        json={
            "space_id": room,
            "epoch": 2,
            "task_id": t2,
            "label_ids": [],
            "uri": f"file:///tmp/sbx-{t}.xlsx",
            "kind": "xlsx",
            "name": f"SecretModel_{t}.xlsx",
        },
    ).json()
    # 3. Calculator created by threaded task
    scen = s.post(
        f"/v1/tasks/{t2}/scenarios",
        json={
            "document": {
                "title": f"Secret Prejoin Model {t}",
                "description": "Pre-join sensitivity",
                "inputs": [{"name": "price", "label": "Price", "type": "currency", "unit": "$m", "default": 125, "min": 50, "max": 300}],
                "formulas": [{"name": "total", "label": "Total", "formula": "price * 2", "format": "currency", "unit": "$m"}],
                "outputs": [{"name": "total", "label": "Total", "format": "currency", "unit": "$m", "headline": True}],
            }
        },
    ).json()
    # 4. Agent-created monitor from threaded task
    mon_r = s.post(
        f"/v1/tasks/{t2}/monitors",
        json={
            "name": f"Secret Monitor {t}",
            "subjects": ["Project Falcon"],
            "figures": [{"name": "EBITDA"}],
            "conditions": [{"type": "below", "subject": "Project Falcon", "figure": "EBITDA", "limit": "$100m"}],
            "schedule": {"every": "weekday", "time": "08:00"},
        },
    )
    mon_r.raise_for_status()
    mon_id = mon_r.json()["monitor_id"]

    # 5. Monitor draft from a pre-join thread reply must be refused (409)
    m2 = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Prejoin reply {t}"}, "thread_root_id": m1},
    ).json()["message_id"]
    r_mdr = s.post(
        f"/v1/spaces/{room}/monitor-drafts",
        json={"requested_by": alice, "request": "watch EBITDA", "message_id": m2},
    )
    assert r_mdr.status_code == 409, f"Expected 409 for pre-join thread monitor draft, got {r_mdr.status_code}"

    # 6. Python session reset inside pre-join thread writes system message & domain_event at epoch 1
    s.post(f"/v1/spaces/{room}/python-session/reset", json={"actor": alice, "thread_root_id": m1}).raise_for_status()
    with _tx() as conn:
        rst_msg = conn.execute(
            "select epoch from message where space_id = %s and thread_root_id = %s and kind = 'event' order by created_at desc limit 1",
            (room, m1),
        ).fetchone()
    assert rst_msg and rst_msg["epoch"] == 1

    # Carol sees NONE of these; Alice sees ALL of them!
    carol_arts = {a["artifact_id"] for a in s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": carol}).json()}
    alice_arts = {a["artifact_id"] for a in s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": alice}).json()}
    assert art["artifact_id"] not in carol_arts and sbx_art["artifact_id"] not in carol_arts
    assert art["artifact_id"] in alice_arts and sbx_art["artifact_id"] in alice_arts

    carol_scens = {sc["scenario_id"] for sc in s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": carol}).json()}
    alice_scens = {sc["scenario_id"] for sc in s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": alice}).json()}
    assert scen["scenario_id"] not in carol_scens
    assert scen["scenario_id"] in alice_scens

    carol_mons = {m["monitor_id"] for m in s.get("/v1/monitors", params={"space_id": room, "viewer": carol}).json()["monitors"]}
    alice_mons = {m["monitor_id"] for m in s.get("/v1/monitors", params={"space_id": room, "viewer": alice}).json()["monitors"]}
    assert mon_id not in carol_mons
    assert mon_id in alice_mons

    # Clean up the monitor and its queued first-check agent_launch so later suites see an empty launch queue.
    s.delete(f"/v1/monitors/{mon_id}", params={"actor": alice}).raise_for_status()
    with _tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where space_id = %s and status = 'queued'", (room,))


def test_prejoin_thread_past_author_does_not_leak_via_search_from_filter(apps):
    """Finding 10: search_entry clamps thread replies to root visibility and past_authors checks roots too,
    so a departed pre-join thread author is hidden from late joiner Carol while remaining searchable by Alice."""
    s = apps["session"]
    t = _tag()
    alice, bob, carol = f"alice_{t}", f"bob_{t}", f"carol_{t}"
    _seed_user(s, alice, f"Alice {t}")
    _seed_user(s, bob, f"UniqueDepartedBob{t}")
    _seed_user(s, carol, f"Carol {t}")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Search Author Room {t}", "created_by": alice, "members": [bob]},
    ).json()["space_id"]
    m1 = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Epoch 1 root {t}"}},
    ).json()["message_id"]

    # Epoch 2: Carol joins; Bob ONLY replies inside hidden pre-join thread M1
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()
    s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": bob, "kind": "chat", "body": {"text": f"Hidden reply by Bob {t}"}, "thread_root_id": m1},
    ).raise_for_status()

    # Epoch 3: Bob leaves the room
    s.delete(f"/v1/spaces/{room}/members/{bob}").raise_for_status()

    res_carol = s.post("/v1/search", params={"viewer": carol}, json={"q": f"from:UniqueDepartedBob{t}"}).json()
    assert not res_carol["filters"], f"Late joiner Carol resolved departed pre-join author: {res_carol['filters']}"

    res_alice = s.post("/v1/search", params={"viewer": alice}, json={"q": f"from:UniqueDepartedBob{t}"}).json()
    assert any(f.get("op") == "from" and f"UniqueDepartedBob{t}" in f.get("label", "") for f in res_alice["filters"]), (
        f"Epoch-1 member Alice should still resolve Bob: {res_alice['filters']}"
    )


def test_migration_0026_repairs_origin_main_legacy_thread_rows_idempotently(apps):
    """Simulate a live database at origin/main (migrations 0001..0018) containing pre-fix leaked thread rows,
    upgrade through 0019..0026, re-run 0026 for idempotency, and verify every legacy row is repaired."""
    from conclave_db import apply_migrations

    base_pg = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432").rstrip("/")
    tmp_db = f"conclave_mig_test_{_tag()}"
    tmp_url = f"{base_pg}/{tmp_db}"
    mig_dir = pathlib.Path(__file__).resolve().parents[1] / "packages/conclave-db/src/conclave_db/migrations"
    main_migs = sorted(p for p in mig_dir.glob("*.sql") if p.name <= "0018_suite_foundation.sql")
    assert len(main_migs) == 18

    with psycopg.connect(f"{base_pg}/postgres", autocommit=True) as admin:
        admin.execute(f'drop database if exists "{tmp_db}" with (force)')
        admin.execute(f'create database "{tmp_db}"')

    try:
        # 1. Bring DB up to origin/main (0001..0018 only).
        with psycopg.connect(tmp_url, autocommit=True) as conn:
            conn.execute(
                "create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())"
            )
            for path in main_migs:
                conn.execute(path.read_text())
                conn.execute("insert into schema_migration (name) values (%s) on conflict do nothing", (path.name,))

        # 2. Seed pre-fix legacy rows exactly as origin/main writes them.
        with psycopg.connect(tmp_url) as conn:
            conn.execute("insert into acg_group (group_id, display_name) values ('g_sec', 'Secret')")
            conn.execute("insert into principal (principal_id, display_name) values ('alice', 'Alice'), ('carol', 'Carol')")
            conn.execute("insert into principal_group (principal_id, group_id) values ('alice', 'g_sec')")
            lbl_sec = conn.execute(
                "insert into label (all_of, any_of) values ('{g_sec}', '{}') returning label_id"
            ).fetchone()[0]
            conn.execute(
                "insert into space (space_id, kind, name, created_by, current_epoch) values ('sp1', 'private', 'Deal', 'alice', 2)"
            )
            conn.execute(
                "insert into space_member (space_id, principal_id, joined_epoch) values ('sp1', 'alice', 1), ('sp1', 'carol', 2)"
            )
            conn.execute(
                "insert into epoch (space_id, epoch, participants, audience, permitted_label_ids, plabels_hash) values ('sp1', 1, '{alice}', '{}', %s, 'h1'), ('sp1', 2, '{alice,carol}', '{}', '{}', 'h2')",
                ([lbl_sec],),
            )
            # Epoch-1 restricted thread root m1
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
                   values ('m_root', 'sp1', 1, 'alice', 'chat', '{"text":"Root secret"}', %s, null)""",
                ([lbl_sec],),
            )
            # Pre-fix epoch-2 reply m_reply (unclamped epoch=2, empty labels!)
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
                   values ('m_reply', 'sp1', 2, 'alice', 'chat', '{"text":"Legacy reply"}', '{}', 'm_root')"""
            )
            # Seed agent_definition + threaded task t_th running in epoch 2 under m_root
            conn.execute("insert into agent_definition (role, version, tools) values ('lead', 1, '{}')")
            conn.execute(
                """insert into task (task_id, root_task_id, space_id, epoch, requested_by, agent_role, agent_version, scope, thread_root_id)
                   values ('t_th', 't_th', 'sp1', 2, 'alice', 'lead', 1, '{}', 'm_root')"""
            )
            # Pre-fix approval card inserted into main feed (thread_root_id=NULL, epoch=2, empty labels!)
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                   values ('m_apr', 'sp1', 2, 'system', 'approval', '{"approval_id":"apr1","subject":"Legacy Secret"}', '{}', 't_th', null)"""
            )
            # Pre-fix pinned memory from m_reply (epoch=2, empty labels!)
            conn.execute(
                """insert into memory (memory_id, space_id, epoch, source_message_id, label_ids, title, body, created_by)
                   values ('mem_leg', 'sp1', 2, 'm_reply', '{}', 'Legacy pin', 'Legacy reply', 'alice')"""
            )
            # Pre-fix task artifact + chunk (epoch=2, empty labels!)
            conn.execute(
                """insert into artifact (artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, series_id, version, title, render_mode, inline_content)
                   values ('art_leg', 'sp1', 2, 't_th', '{}', 'inline://sp1/e2/art_leg', 'markdown', 'legacy.md', 'art_leg', 1, 'Legacy Memo', 'markdown', '# Secret')"""
            )
            conn.execute(
                """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, ord, heading, text)
                   values ('art_leg#0', 'art_leg', 'sp1', 2, 0, 'H', 'Secret chunk')"""
            )
            conn.commit()

        # 3. Upgrade from 0018 to latest (0019..0026) and verify all legacy rows are repaired!
        apply_migrations(tmp_url)

        # 4. Re-run 0026_integration.sql directly to prove idempotency.
        with psycopg.connect(tmp_url, autocommit=True) as conn:
            conn.execute((mig_dir / "0026_integration.sql").read_text())

        with psycopg.connect(tmp_url) as conn:
            m_apr = conn.execute(
                "select epoch, label_ids, thread_root_id from message where message_id = 'm_apr'"
            ).fetchone()
            assert m_apr == (1, [lbl_sec], "m_root"), f"Legacy approval card not repaired: {m_apr}"

            m_rep = conn.execute(
                "select epoch, label_ids from message where message_id = 'm_reply'"
            ).fetchone()
            assert m_rep == (1, [lbl_sec]), f"Legacy reply not repaired: {m_rep}"

            mem = conn.execute(
                "select epoch, label_ids from memory where memory_id = 'mem_leg'"
            ).fetchone()
            assert mem == (1, [lbl_sec]), f"Legacy memory not repaired: {mem}"

            art = conn.execute(
                "select epoch, label_ids from artifact where artifact_id = 'art_leg'"
            ).fetchone()
            assert art == (1, [lbl_sec]), f"Legacy artifact not repaired: {art}"

            chk = conn.execute(
                "select epoch from space_file_chunk where chunk_id = 'art_leg#0'"
            ).fetchone()
            assert chk == (1,), f"Legacy chunk epoch not repaired: {chk}"

            se = conn.execute(
                "select epoch, label_ids from search_entry where kind = 'message' and ref_id = 'm_reply'"
            ).fetchone()
            assert se == (1, [lbl_sec]), f"Legacy search_entry not repaired: {se}"
    finally:
        with psycopg.connect(f"{base_pg}/postgres", autocommit=True) as admin:
            admin.execute(f'drop database if exists "{tmp_db}" with (force)')
