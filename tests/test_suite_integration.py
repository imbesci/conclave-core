"""Cross-track integration tests covering the seams joined across all suite features."""

from __future__ import annotations

import json
import os
import time
import uuid

import pytest
from conclave_db import Database
from conclave_labels import Label
from conclave_policy import intern_label


@pytest.fixture(autouse=True)
def _clean_seam_queue(apps):
    """Keep background launch queue & event cursor isolated across tests in this module."""
    from session_svc import monitor_events

    db = _db()
    with db.tx() as conn:
        monitor_events._on_events(conn)
    yield
    with db.tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status = 'queued'")
        conn.execute("update task set status = 'cancelled' where status = 'running'")
        conn.execute("update monitor set state = 'paused'")
        conn.execute("update content_check set status = 'failed', current = false where status in ('queued', 'checking')")
        monitor_events._on_events(conn)


def _uid(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _seed_person(s, pid: str, name: str, groups: list[str] | None = None, *, barrier: str = "public"):
    gs = groups or ["research"]
    for g in gs:
        assert s.post("/v1/groups", json={"group_id": g, "display_name": g}).status_code in (200, 201)
    assert s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": name, "barrier": barrier, "groups": gs},
    ).status_code in (200, 201)


def _db() -> Database:
    return Database(os.environ["CONCLAVE_APP_DB_URL"])


def test_monitor_waits_for_file_text_ready_and_ignores_failed(apps):
    """Monitors must not fire prematurely on a `text_pending` upload, ignore `file.text_failed`, and alert on `file.text_ready`."""
    from session_svc import monitor_events

    s = apps["session"]
    alice, bob = _uid("alice"), _uid("bob")
    _seed_person(s, alice, "Alice Seam")
    _seed_person(s, bob, "Bob Seam")
    sp = s.post("/v1/spaces", json={"kind": "private", "name": "Monitor File Seam", "created_by": alice}).json()
    sid = sp["space_id"]
    assert s.post(f"/v1/spaces/{sid}/members", json={"principal_id": bob, "added_by": alice}).status_code == 200

    # Create a new-document monitor watching "Helios Corp" on file changes.
    mon = s.post(
        f"/v1/spaces/{sid}/monitors",
        json={
            "created_by": alice,
            "name": "Helios filings",
            "subjects": ["Helios Corp"],
            "figures": [],
            "conditions": [{"type": "new_document"}],
            "schedule": {"every": "none"},
            "on_changes": ["files"],
            "tell": "people",
            "tell_people": [alice],
        },
    )
    assert mon.status_code == 201, mon.text
    mid = mon.json()["monitor_id"]

    # 1) Upload a file whose filename matches Helios Corp, with text_pending=True (background reader hasn't run yet).
    up = s.post(
        f"/v1/spaces/{sid}/uploads",
        json={
            "uploaded_by": bob,
            "uri": f"file:///tmp/{_uid('h')}.pdf",
            "name": "Helios_Corp_Q4.pdf",
            "kind": "pdf",
            "size_bytes": 1024,
            "chunks": [],
            "text_pending": True,
        },
    )
    assert up.status_code == 201, up.text
    aid = up.json()["artifact_id"]

    db = _db()
    with db.tx() as conn:
        monitor_events._on_events(conn)

    # Must NOT alert while file_text is still 'waiting'.
    alerts = s.get(f"/v1/monitors/{mid}", params={"viewer": alice}).json()["alerts"]
    assert alerts == []

    # 2) Simulate background reader failing another upload -> monitor ignores file.text_failed.
    up_bad = s.post(
        f"/v1/spaces/{sid}/uploads",
        json={
            "uploaded_by": bob,
            "uri": f"file:///tmp/{_uid('b')}.pdf",
            "name": "Helios_Corp_corrupt.pdf",
            "kind": "pdf",
            "size_bytes": 1024,
            "chunks": [],
            "text_pending": True,
        },
    )
    assert up_bad.status_code == 201
    bad_id = up_bad.json()["artifact_id"]

    # Claim both queued files via file-text API, finish the first and fail the second.
    claims = {}
    for _ in range(200):
        c = s.post("/v1/file-text/claim", json={}).json().get("file")
        if not c:
            break
        claims[c["artifact_id"]] = c["claim"]
        if aid in claims and bad_id in claims:
            break
    assert aid in claims and bad_id in claims

    assert s.post(
        f"/v1/file-text/{bad_id}/fail",
        json={"claim": claims[bad_id], "error": "corrupt pdf", "retry": False, "discard": True},
    ).status_code == 200
    assert s.post(
        f"/v1/file-text/{aid}/sections",
        json={
            "claim": claims[aid],
            "from_ord": 0,
            "sections": [{"page": 4, "heading": "Highlights", "text": "Helios Corp reported 18% revenue growth."}],
            "pages_read": 4,
        },
    ).status_code == 200
    assert s.post(
        f"/v1/file-text/{aid}/finish",
        json={"claim": claims[aid], "page_count": 4, "meta": {}, "notice": ""},
    ).status_code == 200

    with db.tx() as conn:
        monitor_events._on_events(conn)

    alerts = s.get(f"/v1/monitors/{mid}", params={"viewer": alice}).json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["artifact_id"] == aid
    assert alerts[0]["evidence"]["page"] == 4
    assert "18% revenue growth" in alerts[0]["evidence"]["quote"]


def test_search_covers_grids_monitors_and_scenarios_with_governance(apps):
    """Search finds grids, monitors and scenarios with proper links and enforces membership, epoch and label checks."""
    s = apps["session"]
    alice, bob, outsider = _uid("alice"), _uid("bob"), _uid("out")
    grp_secret = _uid("grp")
    _seed_person(s, alice, "Alice Search", ["research", grp_secret])
    _seed_person(s, bob, "Bob Search", ["research"])
    _seed_person(s, outsider, "Outsider Search", ["research"])

    sp = s.post("/v1/spaces", json={"kind": "private", "name": "Seam Search Room", "created_by": alice}).json()
    sid = sp["space_id"]

    # Create grid, monitor, and scenario BEFORE bob joins (epoch 1).
    g_early = s.post(
        f"/v1/spaces/{sid}/grids",
        json={
            "created_by": alice,
            "title": "EarlyEpochGrid ZephyrOne",
            "questions": [{"title": "Covenant", "question": "What is the ZephyrOne covenant?", "answer_type": "text"}],
        },
    )
    assert g_early.status_code == 201, g_early.text
    g_early_id = g_early.json()["grid_id"]

    m_early = s.post(
        f"/v1/spaces/{sid}/monitors",
        json={
            "created_by": alice,
            "name": "EarlyMonitor ZephyrOne",
            "subjects": ["ZephyrOne Holdings"],
            "figures": [{"name": "Net leverage"}],
            "conditions": [{"type": "new_document"}],
            "schedule": {"every": "none"},
            "on_changes": ["files"],
        },
    )
    assert m_early.status_code == 201, m_early.text
    m_early_id = m_early.json()["monitor_id"]

    sc_early = s.post(
        f"/v1/spaces/{sid}/scenarios",
        json={
            "created_by": alice,
            "document": {
                "title": "EarlyCalc ZephyrOne",
                "description": "Valuation model for ZephyrOne",
                "inputs": [{"name": "rev", "label": "Revenue", "type": "currency", "unit": "$m", "default": 100, "min": 10, "max": 500}],
                "formulas": [{"name": "out", "label": "Output", "formula": "rev * 2", "format": "currency", "unit": "$m"}],
                "outputs": [{"name": "out", "label": "Output", "format": "currency", "unit": "$m", "headline": True}],
            },
        },
    )
    assert sc_early.status_code == 201, sc_early.text
    sc_early_id = sc_early.json()["artifact_id"]

    # Bob joins at epoch 2.
    assert s.post(f"/v1/spaces/{sid}/members", json={"principal_id": bob, "added_by": alice}).status_code == 200

    # Create post-join grid (with a secret-labelled answer row!), monitor, and scenario at epoch 2.
    g_late = s.post(
        f"/v1/spaces/{sid}/grids",
        json={
            "created_by": alice,
            "title": "SharedGrid QuartzTwo",
            "questions": [{"title": "Clause", "question": "Does QuartzTwo allow prepayment?", "answer_type": "text"}],
        },
    )
    assert g_late.status_code == 201, g_late.text
    g_late_id = g_late.json()["grid_id"]
    col_id = s.get(f"/v1/grids/{g_late_id}", params={"viewer": alice}).json()["columns"][0]["column_id"]

    up = s.post(
        f"/v1/spaces/{sid}/uploads",
        json={
            "uploaded_by": alice,
            "uri": f"file:///tmp/{_uid('doc')}.txt",
            "name": "doc.txt",
            "kind": "txt",
            "size_bytes": 120,
            "chunks": [{"page": 1, "heading": "", "text": "Public QuartzTwo text"}],
        },
    ).json()
    add_r = s.post(
        f"/v1/grids/{g_late_id}/rows",
        json={"actor": alice, "artifact_ids": [up["artifact_id"]]},
    )
    assert add_r.status_code in (200, 201), add_r.text
    row_id = s.get(f"/v1/grids/{g_late_id}/rows", params={"viewer": alice}).json()["rows"][0]["row_id"]

    # Put a restricted-label cell answer with a canary word that ONLY alice may read, never bob!
    db = _db()
    with db.tx() as conn:
        sec_lid = int(intern_label(conn, Label.of([grp_secret], [])))
        ans_id = _uid("gan")
        conn.execute(
            """insert into grid_answer
                 (answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind, question,
                  stated, value, display, created_by)
               values (%s, %s, %s, %s, %s, 2, %s, 1, 'agent', 'q', true, '"CANARY-GRID-99"', 'CANARY-GRID-99', %s)""",
            (ans_id, g_late_id, row_id, col_id, sid, [sec_lid], alice),
        )
        conn.execute(
            "update grid_cell set state = 'answered', answer_id = %s where row_id = %s and column_id = %s",
            (ans_id, row_id, col_id),
        )
        conn.execute("update grid_row set label_ids = %s where row_id = %s", ([sec_lid], row_id))

    m_late = s.post(
        f"/v1/spaces/{sid}/monitors",
        json={
            "created_by": alice,
            "name": "SharedMonitor QuartzTwo",
            "subjects": ["QuartzTwo Credit"],
            "figures": [{"name": "Spread"}],
            "conditions": [{"type": "new_document"}],
            "schedule": {"every": "none"},
            "on_changes": ["files"],
        },
    ).json()
    m_late_id = m_late["monitor_id"]

    sc_late = s.post(
        f"/v1/spaces/{sid}/scenarios",
        json={
            "created_by": alice,
            "document": {
                "title": "SharedCalc QuartzTwo",
                "description": "QuartzTwo waterfall calculator",
                "inputs": [{"name": "rev", "label": "Revenue", "type": "currency", "unit": "$m", "default": 50, "min": 10, "max": 200}],
                "formulas": [{"name": "out", "label": "EBITDA", "formula": "rev * 0.4", "format": "currency", "unit": "$m"}],
                "outputs": [{"name": "out", "label": "EBITDA", "format": "currency", "unit": "$m", "headline": True}],
            },
        },
    ).json()
    sc_late_id = sc_late["artifact_id"]

    # Alice finds all three pre-join items under their proper kinds & links (and scenario NOT duplicated under file).
    res_alice = s.post("/v1/search", params={"viewer": alice}, json={"q": "ZephyrOne"}).json()
    by_kind = {g["kind"]: g["items"] for g in res_alice["groups"]}
    assert any(i["id"] == g_early_id and i["link"] == f"/grids/{g_early_id}" for i in by_kind.get("grid", []))
    assert any(i["id"] == m_early_id and i["link"] == f"/monitors/{m_early_id}" for i in by_kind.get("monitor", []))
    assert any(i["id"] == sc_early_id and i["link"] == f"/scenarios/{sc_early_id}" for i in by_kind.get("scenario", []))
    assert not any(i["id"] == sc_early_id for i in by_kind.get("file", []))

    # Late-joining Bob must NOT see ANY of the pre-join items, and Outsider sees NOTHING at all.
    assert s.post("/v1/search", params={"viewer": bob}, json={"q": "ZephyrOne"}).json()["groups"] == []
    assert s.post("/v1/search", params={"viewer": outsider}, json={"q": "QuartzTwo"}).json()["groups"] == []

    # Bob DOES find post-join grid, monitor, and scenario via type: filters.
    for tok, kind, expected_id in [
        ("grid", "grid", g_late_id),
        ("monitor", "monitor", m_late_id),
        ("calculator", "scenario", sc_late_id),
    ]:
        r = s.post("/v1/search", params={"viewer": bob}, json={"q": f"type:{tok} QuartzTwo"}).json()
        assert len(r["groups"]) == 1 and r["groups"][0]["kind"] == kind
        assert any(i["id"] == expected_id for i in r["groups"][0]["items"])

    # Label isolation inside a readable grid: Alice finds CANARY-GRID-99, Bob does NOT!
    assert any(
        i["id"] == g_late_id
        for g in s.post("/v1/search", params={"viewer": alice}, json={"q": "CANARY-GRID-99"}).json()["groups"]
        for i in g["items"]
    )
    assert s.post("/v1/search", params={"viewer": bob}, json={"q": "CANARY-GRID-99"}).json()["groups"] == []


def test_verification_gate_blocks_share_bridge_and_chat_approval(apps):
    """In `required` verification mode, unverified answers cannot be shared or bridged, and email approvals cannot be decided outside."""
    from session_svc import chat_api, notify_events, send_gate, verification
    from session_svc.approval_engine import _args_digest
    from session_svc.bridge import sign_bridge_payload
    from session_svc.config_common import canonical_tool_args

    s = apps["session"]
    alice, bob = _uid("alice"), _uid("bob")
    _seed_person(s, alice, "Alice Verify")
    _seed_person(s, bob, "Bob Verify")

    sp1 = s.post("/v1/spaces", json={"kind": "private", "name": "Verified Room", "created_by": alice}).json()
    sid1 = sp1["space_id"]
    sp2 = s.post("/v1/spaces", json={"kind": "private", "name": "Target Room", "created_by": alice}).json()
    sid2 = sp2["space_id"]

    # Turn verification mode to `required` on sp1.
    assert s.put(
        f"/v1/spaces/{sid1}/verification-setting",
        json={"principal_id": alice, "mode": "required"},
    ).status_code == 200

    # Bind a Slack bridge on sp1 (self-confirmed for alice).
    binding = s.post(
        "/v1/channel-bindings",
        json={
            "actor": alice,
            "space_id": sid1,
            "provider": "slack",
            "external_channel_id": _uid("C"),
            "external_channel_name": "verified-desk",
            "allowed_external_users": {"U_ALICE": alice},
            "post_agent_answers": True,
            "post_approvals": True,
        },
    )
    assert binding.status_code == 201, binding.text
    bid = binding.json()["binding_id"]
    bsecret = binding.json()["signing_secret"]

    # Register `lead` agent definition so tasks can be created.
    assert s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 1, "tools": ["store1.search", "actions.email_send"]},
    ).status_code in (200, 201)

    # Deliver an agent answer with an unsupported figure ($999M).
    t = s.post("/v1/tasks", json={"space_id": sid1, "requested_by": alice, "agent_role": "lead"}).json()
    tid = t["task_id"]
    deliv = s.post(
        f"/v1/tasks/{tid}/deliver",
        json={"author": "lead", "body": {"text": "Revenue reached $999M in Q4 2026."}},
    )
    assert deliv.status_code == 200, deliv.text
    mid = deliv.json()["message_id"]

    # 1) Bridge delivery recorded as `blocked` because the answer hasn't passed verification!
    deliveries = s.get(f"/v1/channel-bindings/{bid}/deliveries", params={"viewer": alice}).json()
    assert len(deliveries) == 1
    assert deliveries[0]["status"] == "blocked"
    assert "verification required" in (deliveries[0]["error"] or "")

    # 2) Sharing that unverified answer to sp2 is blocked with 409 check_required!
    share_res = s.post(f"/v1/messages/{mid}/share", json={"target_space_id": sid2, "shared_by": alice})
    assert share_res.status_code == 409, share_res.text
    assert share_res.json()["detail"]["error"] == "check_required"

    # 3) If we manually mark the check passed with 0 open claims, sharing succeeds!
    db = _db()
    with db.tx() as conn:
        sha = verification.text_digest("Revenue reached $999M in Q4 2026.")
        chk = verification.start_check(
            conn,
            kind="message",
            subject_id=mid,
            space_id=sid1,
            epoch=1,
            label_ids=[],
            sha=sha,
            root_task_id=tid,
            requested_by=alice,
            required=True,
        )
        conn.execute("update content_check set status = 'done', finished_at = now() where check_id = %s", (chk["check_id"],))
    share_ok = s.post(f"/v1/messages/{mid}/share", json={"target_space_id": sid2, "shared_by": alice})
    assert share_ok.status_code == 200, share_ok.text

    # 4) Outgoing email approval in sp1: blocked via /v1/approvals/{id}/decide, webhook callback, AND chat_api.outside_block!
    t2 = s.post("/v1/tasks", json={"space_id": sid1, "requested_by": alice, "agent_role": "lead"}).json()
    tid2 = t2["task_id"]
    email_args = canonical_tool_args(
        "actions.email_send",
        {"to": ["client@example.com"], "subject": "Q4 figures", "body": "Total revenue was $999M."},
    )
    apr = s.post(
        "/v1/approvals",
        json={
            "task_id": tid2,
            "tool": "actions.email_send",
            "args_digest": _args_digest(email_args),
            "summary": {"action": "Send email", "to": ["client@example.com"], "subject": "Q4 figures", "args": email_args},
        },
    )
    assert apr.status_code in (200, 201), apr.text
    aid = apr.json()["approval_id"]

    # Web app decide -> 409 check_required.
    d1 = s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": alice, "allow": True})
    assert d1.status_code == 409
    assert d1.json()["detail"]["error"] == "check_required"

    # Legacy bridge webhook callback -> also 409 check_required (cannot bypass!).
    ts = str(int(time.time()))
    raw = json.dumps(
        {"binding_id": bid, "external_user_id": "U_ALICE", "action": "approval_decide", "approval_id": aid, "allow": True}
    )
    sig = sign_bridge_payload(bsecret, ts, raw.encode("utf-8"))
    cb = s.post(
        "/v1/bridges/slack/callback",
        json={"binding_id": bid, "timestamp": ts, "signature": sig, "raw_body": raw},
    )
    assert cb.status_code == 409, cb.text
    assert cb.json()["detail"]["error"] == "check_required"

    # Chat adapter `outside_block` returns True even if allow_decisions=True on slack!
    with db.tx() as conn:
        conn.execute("update notification_channel set enabled = true, allow_decisions = true where channel = 'slack'")
        loaded = notify_events.load_approval(conn, aid)
        assert send_gate.approval_requires_in_app_check(conn, loaded, sid1) is True
        assert chat_api.outside_block(conn, "slack", loaded, in_channel=False) is True
        # Channel card recorded for this approval must NOT include Approve/Decline buttons.
        card_row = conn.execute(
            "select card_payload from channel_delivery where binding_id = %s and reference_id = %s",
            (bid, aid),
        ).fetchone()
        assert card_row is not None
        assert "conclave_approve" not in json.dumps(card_row["card_payload"])


def test_thread_read_state_persists_and_brief_includes_grids(apps):
    """Thread read timestamps persist in `thread_read` and return on feeds; morning brief includes updated grids."""
    from session_svc import brief, notify_delivery, notify_prefs

    s = apps["session"]
    alice, bob = _uid("alice"), _uid("bob")
    _seed_person(s, alice, "Alice Thread")
    _seed_person(s, bob, "Bob Thread")
    sp = s.post("/v1/spaces", json={"kind": "private", "name": "Thread & Brief Room", "created_by": alice}).json()
    sid = sp["space_id"]
    assert s.post(f"/v1/spaces/{sid}/members", json={"principal_id": bob, "added_by": alice}).status_code == 200

    # Root message + reply from Bob.
    root = s.post(f"/v1/spaces/{sid}/messages", json={"author": alice, "kind": "chat", "body": {"text": "Thread root"}}).json()
    root_id = root["message_id"]
    assert s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": bob, "kind": "chat", "body": {"text": "Bob reply"}, "thread_root_id": root_id},
    ).status_code == 200

    # Before marking thread read, Alice sees thread_read_at as None on both list and page endpoints.
    msgs = s.get(f"/v1/spaces/{sid}/messages", params={"viewer": alice}).json()
    root_row = next(m for m in msgs if m["message_id"] == root_id)
    assert root_row["reply_count"] == 1
    assert root_row["thread_read_at"] is None

    # Mark thread read via notifications read-state API.
    rs = s.post(
        f"/v1/spaces/{sid}/read-state",
        json={"principal_id": alice, "thread_root_id": root_id},
    )
    assert rs.status_code == 200, rs.text

    paged = s.get(f"/v1/spaces/{sid}/messages/page", params={"viewer": alice}).json()["messages"]
    root_after = next(m for m in paged if m["message_id"] == root_id)
    assert root_after["thread_read_at"] is not None
    assert root_after["thread_read_at"] >= root_after["last_reply_at"]

    # Notification category routing for review and citation.reported.
    assert notify_prefs.category_of("review", "info") == "replies"
    assert notify_prefs.category_of("citation.reported", "info") == "replies"

    # Morning brief includes updated grids with readable answered/flagged cells.
    g = s.post(
        f"/v1/spaces/{sid}/grids",
        json={
            "created_by": alice,
            "title": "Brief Credit Grid",
            "questions": [{"title": "Maturity", "question": "Maturity date?", "answer_type": "text"}],
        },
    ).json()
    up = s.post(
        f"/v1/spaces/{sid}/uploads",
        json={
            "uploaded_by": alice,
            "uri": f"file:///tmp/{_uid('g')}.txt",
            "name": "note.txt",
            "kind": "txt",
            "size_bytes": 40,
            "chunks": [{"page": 1, "heading": "", "text": "Matures 2029"}],
        },
    ).json()
    assert s.post(f"/v1/grids/{g['grid_id']}/rows", json={"actor": alice, "artifact_ids": [up["artifact_id"]]}).status_code in (200, 201)
    row_id = s.get(f"/v1/grids/{g['grid_id']}/rows", params={"viewer": alice}).json()["rows"][0]["row_id"]
    db = _db()
    with db.tx() as conn:
        conn.execute(
            "update grid_cell set state = 'answered', flag = 'agent', flag_reason = 'Check date' where row_id = %s",
            (row_id,),
        )
        conn.execute("update grid set updated_at = now() where grid_id = %s", (g["grid_id"],))
        b = brief.build_brief(conn, alice)
    grid_sec = next((sec for sec in b["sections"] if sec["id"] == "grids"), None)
    assert grid_sec is not None
    assert any("Brief Credit Grid" in ln["text"] and ln["link"] == f"/grids/{g['grid_id']}" for ln in grid_sec["lines"])
    # Outside brief must use safe wording without leaking the grid title!
    with db.tx() as conn:
        out = brief.outside_brief(conn, b, allow_body=False)
    assert "Brief Credit Grid" not in json.dumps(out)
    # Also ensure notify_delivery imports cleanly with our verification guard.
    assert callable(notify_delivery.outside_message)


def test_append_only_suite_tables_revoke_delete_for_conclave_core(apps):
    import psycopg

    s = apps["session"]
    db = _db()
    no_delete = (
        "monitor_check",
        "monitor_reading",
        "monitor_alert",
        "notification_channel",
        "notification_delivery",
        "chat_connection",
        "chat_account",
        "morning_brief",
        "artifact_review",
    )
    no_update = ("monitor_reading", "monitor_alert", "morning_brief")

    with db.tx() as conn:
        for tbl in no_delete:
            priv = conn.execute(
                "select has_table_privilege('conclave_core', %s, 'DELETE') as d, "
                "has_table_privilege('conclave_core', %s, 'TRUNCATE') as t",
                (tbl, tbl),
            ).fetchone()
            assert priv["d"] is False and priv["t"] is False, f"{tbl} still grants DELETE/TRUNCATE to conclave_core"
        for tbl in no_update:
            upd = conn.execute("select has_table_privilege('conclave_core', %s, 'UPDATE') as u", (tbl,)).fetchone()["u"]
            assert upd is False, f"{tbl} still grants UPDATE to conclave_core"

    # Verify ON DELETE CASCADE from monitor -> monitor_check still works as conclave_core, while direct delete fails
    alice = _uid("priv_a")
    s.post("/v1/principals", json={"principal_id": alice, "display_name": "Alice", "groups": []}).raise_for_status()
    room = s.post("/v1/spaces", json={"kind": "private", "name": "Priv Room", "created_by": alice, "members": [alice]}).json()["space_id"]
    mon_id = s.post(
        f"/v1/spaces/{room}/monitors",
        json={
            "created_by": alice,
            "name": "Priv Mon",
            "subjects": ["Acme"],
            "figures": [{"name": "Exposure"}],
            "conditions": [{"type": "above", "limit": "5"}],
            "schedule": {"every": "weekday", "time": "08:00"},
        },
    ).json()["monitor_id"]

    with db.tx() as conn:
        conn.execute("set local role conclave_core")
        with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
            conn.execute("delete from monitor_check where monitor_id = %s", (mon_id,))
        conn.execute("delete from monitor where monitor_id = %s", (mon_id,))
        left = conn.execute("select count(*)::int as n from monitor_check where monitor_id = %s", (mon_id,)).fetchone()["n"]
        assert left == 0
