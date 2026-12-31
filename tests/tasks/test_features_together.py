"""Cross-track integration tests covering the seams joined across all suite features."""

from __future__ import annotations

import json
import time

import psycopg
import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(autouse=True)
def _clean_seam_queue(cf: CoreFactory):
    """Keep background launch queue & event cursor isolated across tests in this module."""
    from session_svc.monitors import event_triggers as monitor_events

    with cf.tx() as conn:
        monitor_events._on_events(conn)
    yield
    with cf.tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status = 'queued'")
        conn.execute("update task set status = 'cancelled' where status = 'running'")
        conn.execute("update monitor set state = 'paused'")
        conn.execute(
            "update content_check set status = 'failed', current = false where status in ('queued', 'checking')"
        )
        monitor_events._on_events(conn)


def _person(cf: CoreFactory, key: str, name: str, groups: list[str] | None = None) -> str:
    gs = list(groups or ["research"])
    for g in gs:
        cf.group(g, raw=True)
    return cf.principal(key, name, groups=gs, barrier="public")


def _monitor(
    s,
    sid: str,
    created_by: str,
    name: str,
    subjects: list[str],
    *,
    figures=(),
    conditions=({"type": "new_document"},),
    schedule=None,
    **kw,
) -> str:
    body = {
        "created_by": created_by,
        "name": name,
        "subjects": subjects,
        "figures": list(figures),
        "conditions": list(conditions),
        "schedule": schedule or {"every": "none"},
        **kw,
    }
    return ok(s.post(f"/v1/spaces/{sid}/monitors", json=body), 201)["monitor_id"]


def _grid(s, sid: str, created_by: str, title: str, q_title: str, question: str) -> str:
    return ok(
        s.post(
            f"/v1/spaces/{sid}/grids",
            json={
                "created_by": created_by,
                "title": title,
                "questions": [{"title": q_title, "question": question, "answer_type": "text"}],
            },
        ),
        201,
    )["grid_id"]


def _scenario(
    s,
    sid: str,
    created_by: str,
    title: str,
    desc: str,
    *,
    formula: str,
    default: int,
    max_v: int,
    out_label: str,
) -> str:
    return ok(
        s.post(
            f"/v1/spaces/{sid}/scenarios",
            json={
                "created_by": created_by,
                "document": {
                    "title": title,
                    "description": desc,
                    "inputs": [
                        {
                            "name": "rev",
                            "label": "Revenue",
                            "type": "currency",
                            "unit": "$m",
                            "default": default,
                            "min": 10,
                            "max": max_v,
                        }
                    ],
                    "formulas": [
                        {
                            "name": "out",
                            "label": out_label,
                            "formula": formula,
                            "format": "currency",
                            "unit": "$m",
                        }
                    ],
                    "outputs": [
                        {
                            "name": "out",
                            "label": out_label,
                            "format": "currency",
                            "unit": "$m",
                            "headline": True,
                        }
                    ],
                },
            },
        ),
        201,
    )["artifact_id"]


def _upload_pending(cf: CoreFactory, sid: str, who: str, name: str, tag: str) -> str:
    return ok(
        cf.s.post(
            f"/v1/spaces/{sid}/uploads",
            json={
                "uploaded_by": who,
                "uri": f"file:///tmp/{cf.uid(tag)}.pdf",
                "name": name,
                "kind": "pdf",
                "size_bytes": 1024,
                "chunks": [],
                "text_pending": True,
            },
        ),
        201,
    )["artifact_id"]


def _search(s, viewer: str, q: str) -> dict:
    return ok(s.post("/v1/search", params={"viewer": viewer}, json={"q": q}))


def test_monitor_waits_for_file_text_ready_and_ignores_failed(cf: CoreFactory):
    """Monitors must not fire prematurely on a `text_pending` upload, ignore `file.text_failed`, and alert on `file.text_ready`."""
    from session_svc.monitors import event_triggers as monitor_events

    s = cf.s
    alice, bob = _person(cf, "alice", "Alice Seam"), _person(cf, "bob", "Bob Seam")
    sid = cf.space(alice, [bob], name="Monitor File Seam")

    mid = _monitor(
        s,
        sid,
        alice,
        "Helios filings",
        ["Helios Corp"],
        on_changes=["files"],
        tell="people",
        tell_people=[alice],
    )

    aid = _upload_pending(cf, sid, bob, "Helios_Corp_Q4.pdf", "h")
    with cf.tx() as conn:
        monitor_events._on_events(conn)
    assert ok(s.get(f"/v1/monitors/{mid}", params={"viewer": alice}))["alerts"] == []

    bad_id = _upload_pending(cf, sid, bob, "Helios_Corp_corrupt.pdf", "b")

    claims: dict[str, str] = {}
    for _ in range(200):
        c = ok(s.post("/v1/file-text/claim", json={})).get("file")
        if not c:
            break
        claims[c["artifact_id"]] = c["claim"]
        if aid in claims and bad_id in claims:
            break
    assert aid in claims and bad_id in claims

    ok(
        s.post(
            f"/v1/file-text/{bad_id}/fail",
            json={"claim": claims[bad_id], "error": "corrupt pdf", "retry": False, "discard": True},
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{aid}/sections",
            json={
                "claim": claims[aid],
                "from_ord": 0,
                "pages_read": 4,
                "sections": [
                    {"page": 4, "heading": "Highlights", "text": "Helios Corp reported 18% revenue growth."}
                ],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{aid}/finish",
            json={"claim": claims[aid], "page_count": 4, "meta": {}, "notice": ""},
        ),
        200,
    )

    with cf.tx() as conn:
        monitor_events._on_events(conn)

    alerts = ok(s.get(f"/v1/monitors/{mid}", params={"viewer": alice}))["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["artifact_id"] == aid and alerts[0]["evidence"]["page"] == 4
    assert "18% revenue growth" in alerts[0]["evidence"]["quote"]


def test_search_covers_grids_monitors_and_scenarios_with_governance(cf: CoreFactory):
    """Search finds grids, monitors and scenarios with proper links and enforces membership, epoch and label checks."""
    s = cf.s
    grp_secret = cf.uid("grp")
    alice = _person(cf, "alice", "Alice Search", ["research", grp_secret])
    bob = _person(cf, "bob", "Bob Search")
    outsider = _person(cf, "out", "Outsider Search")
    sid = cf.space(alice, name="Seam Search Room")

    g_early_id = _grid(
        s, sid, alice, "EarlyEpochGrid ZephyrOne", "Covenant", "What is the ZephyrOne covenant?"
    )
    m_early_id = _monitor(
        s,
        sid,
        alice,
        "EarlyMonitor ZephyrOne",
        ["ZephyrOne Holdings"],
        figures=[{"name": "Net leverage"}],
        on_changes=["files"],
    )
    sc_early_id = _scenario(
        s,
        sid,
        alice,
        "EarlyCalc ZephyrOne",
        "Valuation model for ZephyrOne",
        formula="rev * 2",
        default=100,
        max_v=500,
        out_label="Output",
    )

    ok(s.post(f"/v1/spaces/{sid}/members", json={"principal_id": bob, "added_by": alice}), 200)

    g_late_id = _grid(s, sid, alice, "SharedGrid QuartzTwo", "Clause", "Does QuartzTwo allow prepayment?")
    col_id = ok(s.get(f"/v1/grids/{g_late_id}", params={"viewer": alice}))["columns"][0]["column_id"]
    doc_id = cf.upload(sid, alice, "doc.txt", kind="txt", text="Public QuartzTwo text")
    ok(s.post(f"/v1/grids/{g_late_id}/rows", json={"actor": alice, "artifact_ids": [doc_id]}), (200, 201))
    row_id = ok(s.get(f"/v1/grids/{g_late_id}/rows", params={"viewer": alice}))["rows"][0]["row_id"]

    sec_lid = cf.label([grp_secret])
    ans_id = cf.uid("gan")
    with cf.tx() as conn:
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

    m_late_id = _monitor(
        s,
        sid,
        alice,
        "SharedMonitor QuartzTwo",
        ["QuartzTwo Credit"],
        figures=[{"name": "Spread"}],
        on_changes=["files"],
    )
    sc_late_id = _scenario(
        s,
        sid,
        alice,
        "SharedCalc QuartzTwo",
        "QuartzTwo waterfall calculator",
        formula="rev * 0.4",
        default=50,
        max_v=200,
        out_label="EBITDA",
    )

    by_kind = {g["kind"]: g["items"] for g in _search(s, alice, "ZephyrOne")["groups"]}
    assert any(i["id"] == g_early_id and i["link"] == f"/grids/{g_early_id}" for i in by_kind.get("grid", []))
    assert any(
        i["id"] == m_early_id and i["link"] == f"/monitors/{m_early_id}" for i in by_kind.get("monitor", [])
    )
    assert any(
        i["id"] == sc_early_id and i["link"] == f"/scenarios/{sc_early_id}"
        for i in by_kind.get("scenario", [])
    )
    assert not any(i["id"] == sc_early_id for i in by_kind.get("file", []))

    assert _search(s, bob, "ZephyrOne")["groups"] == []
    assert _search(s, outsider, "QuartzTwo")["groups"] == []

    for tok, kind, expected_id in (
        ("grid", "grid", g_late_id),
        ("monitor", "monitor", m_late_id),
        ("calculator", "scenario", sc_late_id),
    ):
        r = _search(s, bob, f"type:{tok} QuartzTwo")
        assert len(r["groups"]) == 1 and r["groups"][0]["kind"] == kind
        assert any(i["id"] == expected_id for i in r["groups"][0]["items"])

    assert any(
        i["id"] == g_late_id for g in _search(s, alice, "CANARY-GRID-99")["groups"] for i in g["items"]
    )
    assert _search(s, bob, "CANARY-GRID-99")["groups"] == []


def test_verification_gate_blocks_share_bridge_and_chat_approval(cf: CoreFactory):
    """In `required` verification mode, unverified answers cannot be shared or bridged, and email approvals cannot be decided outside."""
    from session_svc.approvals.policy_matching import _args_digest
    from session_svc.config.tool_arguments import canonical_tool_args
    from session_svc.notifications.event_notices import settling
    from session_svc.teams.bridge.schemas import sign_bridge_payload
    from session_svc.teams.chat import visibility
    from session_svc.verification.checks import settings, starting
    from session_svc.verification.send_gate import requesting

    s = cf.s
    alice = _person(cf, "alice", "Alice Verify")
    _person(cf, "bob", "Bob Verify")
    sid1, sid2 = cf.space(alice, name="Verified Room"), cf.space(alice, name="Target Room")

    ok(
        s.put(f"/v1/spaces/{sid1}/verification-setting", json={"principal_id": alice, "mode": "required"}),
        200,
    )
    binding = ok(
        s.post(
            "/v1/channel-bindings",
            json={
                "actor": alice,
                "space_id": sid1,
                "provider": "teams",
                "external_channel_id": cf.uid("C"),
                "external_channel_name": "verified-desk",
                "allowed_external_users": {"U_ALICE": alice},
                "post_agent_answers": True,
                "post_approvals": True,
            },
        ),
        201,
    )
    bid, bsecret = binding["binding_id"], binding["signing_secret"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={"role": "lead", "version": 1, "tools": ["store1.search", "actions.email_send"]},
        ),
        (200, 201),
    )

    tid = cf.task(sid1, alice)["task_id"]
    mid = ok(
        s.post(
            f"/v1/tasks/{tid}/deliver",
            json={"author": "lead", "body": {"text": "Revenue reached $999M in Q4 2026."}},
        ),
        200,
    )["message_id"]

    deliveries = ok(s.get(f"/v1/channel-bindings/{bid}/deliveries", params={"viewer": alice}))
    assert (
        len(deliveries) == 1
        and deliveries[0]["status"] == "blocked"
        and "verification required" in (deliveries[0]["error"] or "")
    )

    assert (
        ok(s.post(f"/v1/messages/{mid}/share", json={"target_space_id": sid2, "shared_by": alice}), 409)[
            "detail"
        ]["error"]
        == "check_required"
    )

    with cf.tx() as conn:
        chk = starting.start_check(
            conn,
            kind="message",
            subject_id=mid,
            space_id=sid1,
            epoch=1,
            label_ids=[],
            sha=settings.text_digest("Revenue reached $999M in Q4 2026."),
            root_task_id=tid,
            requested_by=alice,
            required=True,
        )
        conn.execute(
            "update content_check set status = 'done', finished_at = now() where check_id = %s",
            (chk["check_id"],),
        )
    ok(s.post(f"/v1/messages/{mid}/share", json={"target_space_id": sid2, "shared_by": alice}), 200)

    tid2 = cf.task(sid1, alice)["task_id"]
    email_args = canonical_tool_args(
        "actions.email_send",
        {"to": ["client@example.com"], "subject": "Q4 figures", "body": "Total revenue was $999M."},
    )
    aid = ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": tid2,
                "tool": "actions.email_send",
                "args_digest": _args_digest(email_args),
                "summary": {
                    "action": "Send email",
                    "to": ["client@example.com"],
                    "subject": "Q4 figures",
                    "args": email_args,
                },
            },
        ),
        (200, 201),
    )["approval_id"]

    assert (
        ok(s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": alice, "allow": True}), 409)["detail"][
            "error"
        ]
        == "check_required"
    )

    ts = str(int(time.time()))
    raw = json.dumps(
        {
            "binding_id": bid,
            "external_user_id": "U_ALICE",
            "action": "approval_decide",
            "approval_id": aid,
            "allow": True,
        }
    )
    cb = s.post(
        "/v1/bridges/teams/callback",
        json={
            "binding_id": bid,
            "timestamp": ts,
            "signature": sign_bridge_payload(bsecret, ts, raw.encode("utf-8")),
            "raw_body": raw,
        },
    )
    assert ok(cb, 409)["detail"]["error"] == "check_required"

    with cf.tx() as conn:
        conn.execute(
            "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
        )
        loaded = settling.load_approval(conn, aid)
        assert requesting.approval_requires_in_app_check(conn, loaded, sid1) is True
        assert visibility.outside_block(conn, "teams", loaded, in_channel=False) is True
        card_row = conn.execute(
            "select card_payload from channel_delivery where binding_id = %s and reference_id = %s",
            (bid, aid),
        ).fetchone()
        assert card_row is not None and "conclave_approve" not in json.dumps(card_row["card_payload"])


def test_thread_read_state_persists_and_brief_includes_grids(cf: CoreFactory):
    """Thread read timestamps persist in `thread_read` and return on feeds; morning brief includes updated grids."""
    from session_svc.notifications import preferences as notify_prefs
    from session_svc.notifications.delivery import composing
    from session_svc.notifications.morning_brief import building

    s = cf.s
    alice, bob = _person(cf, "alice", "Alice Thread"), _person(cf, "bob", "Bob Thread")
    sid = cf.space(alice, [bob], name="Thread & Brief Room")

    root_id = cf.message(sid, alice, "Thread root")["message_id"]
    cf.message(sid, bob, "Bob reply", thread_root_id=root_id)

    root_row = next(
        m
        for m in ok(s.get(f"/v1/spaces/{sid}/messages", params={"viewer": alice}))
        if m["message_id"] == root_id
    )
    assert root_row["reply_count"] == 1 and root_row["thread_read_at"] is None

    ok(s.post(f"/v1/spaces/{sid}/read-state", json={"principal_id": alice, "thread_root_id": root_id}), 200)
    paged = ok(s.get(f"/v1/spaces/{sid}/messages/page", params={"viewer": alice}))["messages"]
    root_after = next(m for m in paged if m["message_id"] == root_id)
    assert (
        root_after["thread_read_at"] is not None
        and root_after["thread_read_at"] >= root_after["last_reply_at"]
    )

    assert notify_prefs.category_of("review", "info") == "replies"
    assert notify_prefs.category_of("citation.reported", "info") == "replies"

    gid = _grid(s, sid, alice, "Brief Credit Grid", "Maturity", "Maturity date?")
    doc_id = cf.upload(sid, alice, "note.txt", kind="txt", text="Matures 2029")
    ok(s.post(f"/v1/grids/{gid}/rows", json={"actor": alice, "artifact_ids": [doc_id]}), (200, 201))
    row_id = ok(s.get(f"/v1/grids/{gid}/rows", params={"viewer": alice}))["rows"][0]["row_id"]
    with cf.tx() as conn:
        conn.execute(
            "update grid_cell set state = 'answered', flag = 'agent', flag_reason = 'Check date' where row_id = %s",
            (row_id,),
        )
        conn.execute("update grid set updated_at = now() where grid_id = %s", (gid,))
        b = building.build_brief(conn, alice)
    grid_sec = next((sec for sec in b["sections"] if sec["id"] == "grids"), None)
    assert grid_sec is not None
    assert any(
        "Brief Credit Grid" in ln["text"] and ln["link"] == f"/grids/{gid}" for ln in grid_sec["lines"]
    )
    with cf.tx() as conn:
        out = building.outside_brief(conn, b, allow_body=False)
    assert "Brief Credit Grid" not in json.dumps(out)
    assert callable(composing.outside_message)


def test_append_only_suite_tables_revoke_delete_for_conclave_core(cf: CoreFactory):
    no_delete = (
        "monitor_check",
        "monitor_reading",
        "monitor_alert",
        "notification_channel",
        "notification_delivery",
        "chat_account",
        "artifact_review",
    )
    no_update = ("monitor_reading", "monitor_alert")

    with cf.tx() as conn:
        for tbl in no_delete:
            priv = conn.execute(
                "select has_table_privilege('conclave_core', %s, 'DELETE') as d, "
                "has_table_privilege('conclave_core', %s, 'TRUNCATE') as t",
                (tbl, tbl),
            ).fetchone()
            assert priv["d"] is False and priv["t"] is False, (
                f"{tbl} still grants DELETE/TRUNCATE to conclave_core"
            )
        for tbl in no_update:
            upd = conn.execute(
                "select has_table_privilege('conclave_core', %s, 'UPDATE') as u", (tbl,)
            ).fetchone()["u"]
            assert upd is False, f"{tbl} still grants UPDATE to conclave_core"

    alice = cf.principal("priv_a", "Alice")
    room = cf.space(alice, name="Priv Room")
    mon_id = _monitor(
        cf.s,
        room,
        alice,
        "Priv Mon",
        ["Acme"],
        figures=[{"name": "Exposure"}],
        conditions=[{"type": "above", "limit": "5"}],
        schedule={"every": "weekday", "time": "08:00"},
    )
    with cf.tx() as conn:
        conn.execute("set local role conclave_core")
        with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
            conn.execute("delete from monitor_check where monitor_id = %s", (mon_id,))
        conn.execute("delete from monitor where monitor_id = %s", (mon_id,))
        left = conn.execute(
            "select count(*)::int as n from monitor_check where monitor_id = %s", (mon_id,)
        ).fetchone()["n"]
        assert left == 0
