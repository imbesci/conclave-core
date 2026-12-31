"""Cross-branch integration seam tests for MERGE3 (access x verification x product x scenarios x review)."""

from __future__ import annotations

import uuid


def _db():
    from session_svc.app import db

    return db


def _ok(r):
    assert r.status_code < 300, r.text
    return r.json()


def _setup_world(apps):
    s, p = apps["session"], apps["policy"]
    t = uuid.uuid4().hex[:6]
    g_open = f"m3_open_{t}"
    g_deal = f"m3_deal_{t}"
    _ok(s.post("/v1/groups", json={"group_id": g_open, "display_name": g_open, "allow_release": True}))
    _ok(s.post("/v1/groups", json={"group_id": g_deal, "display_name": g_deal, "allow_release": False}))
    ada = f"m3_ada_{t}"
    ben = f"m3_ben_{t}"
    cy = f"m3_cy_{t}"
    comp = f"m3_comp_{t}"
    _ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": ada,
                "display_name": f"Ada {t}",
                "barrier": "public",
                "groups": [g_open, g_deal],
            },
        )
    )
    _ok(
        s.post(
            "/v1/principals",
            json={"principal_id": ben, "display_name": f"Ben {t}", "barrier": "public", "groups": [g_open]},
        )
    )
    _ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": cy,
                "display_name": f"Cy {t}",
                "barrier": "public",
                "groups": [g_open, g_deal],
            },
        )
    )
    _ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": comp,
                "display_name": f"Comp {t}",
                "barrier": "public",
                "is_compliance": True,
                "groups": [],
            },
        )
    )
    _ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "m3_lead",
                "version": 1,
                "tools": ["store1.*", "docs.*", "actions.email_send", "scenarios.*"],
            },
        )
    )
    lbl_deal = _ok(p.post("/v1/labels:intern", json={"all_of": [g_deal], "any_of": []}))["label_id"]
    return {
        "s": s,
        "p": p,
        "t": t,
        "ada": ada,
        "ben": ben,
        "cy": cy,
        "comp": comp,
        "g_open": g_open,
        "g_deal": g_deal,
        "lbl_deal": lbl_deal,
    }


def test_send_gate_uses_unified_approval_visibility_and_blocks_removed_decider(apps):
    """Removed members (even if they previously decided stage 0) and late joiners cannot open send-checks."""
    w = _setup_world(apps)
    s = w["s"]
    room = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Gate Room",
                "created_by": w["ada"],
                "members": [w["ada"], w["cy"]],
            },
        )
    )["space_id"]
    pol = _ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": w["comp"],
                "name": f"Two step {w['t']}",
                "owner_tier": "compliance",
                "space_id": room,
                "tool_pattern": "actions.email_send",
                "stages": [{"role": "requester"}, {"role": "peer"}],
            },
        )
    )
    try:
        tid = _ok(
            s.post("/v1/tasks", json={"space_id": room, "requested_by": w["ada"], "agent_role": "m3_lead"})
        )["task_id"]
        apr = _ok(
            s.post(
                "/v1/approvals",
                json={
                    "task_id": tid,
                    "tool": "actions.email_send",
                    "args_digest": "sha256:abc",
                    "summary": {
                        "action": "Send email",
                        "to": ["ext@example.com"],
                        "subject": "Hi",
                        "body": "Text",
                    },
                },
            )
        )["approval_id"]
        _ok(s.post(f"/v1/approvals/{apr}/decide", json={"principal_id": w["ada"], "allow": True}))
        assert s.get(f"/v1/send-checks/approval/{apr}", params={"viewer": w["ada"]}).status_code == 200
        assert s.get(f"/v1/send-checks/approval/{apr}", params={"viewer": w["cy"]}).status_code == 200

        _ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": w["ben"], "added_by": w["ada"]}))
        assert s.get(f"/v1/send-checks/approval/{apr}", params={"viewer": w["ben"]}).status_code == 404

        _ok(s.delete(f"/v1/spaces/{room}/members/{w['ada']}"))
        assert s.get(f"/v1/send-checks/approval/{apr}", params={"viewer": w["ada"]}).status_code == 404
    finally:
        s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": w["comp"]})


def test_share_of_thread_reply_carries_thread_root_labels_and_verification_mode(apps):
    """Copying an agent reply from a thread carries both the thread root's labels and the strictest verification rule."""
    w = _setup_world(apps)
    s = w["s"]
    src_room = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Req Thread Room",
                "created_by": w["ada"],
                "members": [w["ada"], w["cy"]],
            },
        )
    )["space_id"]
    _ok(
        s.put(
            f"/v1/spaces/{src_room}/verification-setting", json={"mode": "required", "principal_id": w["ada"]}
        )
    )
    ok_dest = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Deal Peer Room",
                "created_by": w["ada"],
                "members": [w["ada"], w["cy"]],
            },
        )
    )["space_id"]
    _ok(s.put(f"/v1/spaces/{ok_dest}/verification-setting", json={"mode": "off", "principal_id": w["ada"]}))
    wide_dest = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Open Room",
                "created_by": w["ada"],
                "members": [w["ada"], w["ben"]],
            },
        )
    )["space_id"]
    _ok(s.put(f"/v1/spaces/{wide_dest}/verification-setting", json={"mode": "off", "principal_id": w["ada"]}))

    root_id = _ok(
        s.post(f"/v1/spaces/{src_room}/messages", json={"author": w["ada"], "body": {"text": "Deal topic"}})
    )["message_id"]
    with _db().tx() as conn:
        conn.execute("update message set label_ids = %s where message_id = %s", ([w["lbl_deal"]], root_id))

    tid = _ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": src_room,
                "requested_by": w["ada"],
                "agent_role": "m3_lead",
                "thread_root_id": root_id,
            },
        )
    )["task_id"]
    reply_id = _ok(s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Summary complete."}}))[
        "message_id"
    ]

    with _db().tx() as conn:
        conn.execute("update message set label_ids = '{}' where message_id = %s", (reply_id,))
    from session_svc.automation.jobs import run_job

    _ok(s.post(f"/v1/messages/{reply_id}/verification", json={"principal_id": w["ada"]}))
    run_job(_db(), "verify-run")

    blocked = s.post(
        f"/v1/messages/{reply_id}/share", json={"target_space_id": wide_dest, "shared_by": w["ada"]}
    )
    assert blocked.status_code in (403, 409), blocked.text

    shared = _ok(
        s.post(f"/v1/messages/{reply_id}/share", json={"target_space_id": ok_dest, "shared_by": w["ada"]})
    )
    shared_msg = next(
        m
        for m in _ok(s.get(f"/v1/spaces/{ok_dest}/messages", params={"viewer": w["ada"]}))
        if m["message_id"] == shared["message_id"]
    )
    assert w["lbl_deal"] in shared_msg["label_ids"]
    assert shared_msg["body"].get("shared_from_space_id") == src_room
    assert shared_msg["body"].get("verification_required") is True

    assert s.post(
        f"/v1/messages/{shared['message_id']}/share",
        json={"target_space_id": wide_dest, "shared_by": w["ada"]},
    ).status_code in (403, 409)
    rel = s.post(
        "/v1/releases",
        json={
            "source_message_id": reply_id,
            "target_space_id": wide_dest,
            "requested_by": w["ada"],
            "redacted_text": "Redacted",
            "justification": "Test",
        },
    )
    assert rel.status_code == 403


def test_address_reflects_thread_root_and_file_label_limits_in_division_and_private_rooms(apps):
    """/address notices and hidden_from match live label visibility in both division and private rooms."""
    w = _setup_world(apps)
    s = w["s"]
    div = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "division",
                "name": f"Div {w['t']}",
                "created_by": w["ada"],
                "admission": [[w["g_open"]]],
            },
        )
    )["space_id"]
    _ok(s.post(f"/v1/spaces/{div}/members", json={"principal_id": w["ben"], "added_by": w["ada"]}))
    _ok(s.post(f"/v1/spaces/{div}/members", json={"principal_id": w["cy"], "added_by": w["ada"]}))

    root_id = _ok(
        s.post(f"/v1/spaces/{div}/messages", json={"author": w["ada"], "body": {"text": "Deal root"}})
    )["message_id"]
    with _db().tx() as conn:
        conn.execute("update message set label_ids = %s where message_id = %s", ([w["lbl_deal"]], root_id))

    res_people = _ok(
        s.post(
            f"/v1/spaces/{div}/address",
            json={
                "author": w["ada"],
                "text": "Reply",
                "to": "people",
                "thread_root_id": root_id,
            },
        )
    )
    assert [p["principal_id"] for p in res_people["hidden_from"]] == [w["ben"]]
    assert f"Ben {w['t']}" in res_people["attachment_notice"]
    assert w["g_deal"] not in res_people["attachment_notice"]

    res_agent = _ok(
        s.post(
            f"/v1/spaces/{div}/address",
            json={
                "author": w["ada"],
                "text": "@agent summarize",
                "to": "agent",
                "thread_root_id": root_id,
            },
        )
    )
    assert "agent can't read the start of this thread" in res_agent["attachment_notice"].lower()
    assert w["g_deal"] not in res_agent["attachment_notice"]

    assert (
        s.post(
            f"/v1/spaces/{div}/address",
            json={
                "author": w["ben"],
                "text": "Probe",
                "to": "people",
                "thread_root_id": root_id,
            },
        ).status_code
        == 404
    )


def test_earlier_messages_hidden_with_clamped_epochs_and_no_newcomer_leak(apps):
    """Clamped thread replies still trigger earlier_messages_hidden for original members and never for newcomers."""
    w = _setup_world(apps)
    s = w["s"]
    room = _ok(
        s.post(
            "/v1/spaces",
            json={"kind": "private", "name": "Clamp Room", "created_by": w["ada"], "members": [w["ada"]]},
        )
    )["space_id"]
    root_id = _ok(
        s.post(f"/v1/spaces/{room}/messages", json={"author": w["ada"], "body": {"text": "Epoch 1 topic"}})
    )["message_id"]
    _ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": w["ben"], "added_by": w["ada"]}))
    rep = _ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={"author": w["ada"], "body": {"text": "Still private"}, "thread_root_id": root_id},
        )
    )
    assert rep["epoch"] == 1

    t_ada = _ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": room,
                "requested_by": w["ada"],
                "agent_role": "m3_lead",
                "thread_root_id": root_id,
            },
        )
    )["task_id"]
    hist_ada = _ok(s.get(f"/v1/tasks/{t_ada}/history"))
    assert hist_ada["turns"] == []
    assert hist_ada.get("earlier_messages_hidden") is True

    assert (
        s.post(
            "/v1/tasks",
            json={
                "space_id": room,
                "requested_by": w["ben"],
                "agent_role": "m3_lead",
                "thread_root_id": root_id,
            },
        ).status_code
        == 404
    )

    t_ben_top = _ok(
        s.post("/v1/tasks", json={"space_id": room, "requested_by": w["ben"], "agent_role": "m3_lead"})
    )["task_id"]
    assert "earlier_messages_hidden" not in _ok(s.get(f"/v1/tasks/{t_ben_top}/history"))
    new_root = _ok(
        s.post(f"/v1/spaces/{room}/messages", json={"author": w["ben"], "body": {"text": "Epoch 2 topic"}})
    )["message_id"]
    t_ben_thr = _ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": room,
                "requested_by": w["ben"],
                "agent_role": "m3_lead",
                "thread_root_id": new_root,
            },
        )
    )["task_id"]
    assert "earlier_messages_hidden" not in _ok(s.get(f"/v1/tasks/{t_ben_thr}/history"))


def test_scenario_workbook_download_respects_thread_labels_removal_and_audit_redaction(apps):
    """Workbook plan/download enforces thread-root labels, room membership, newcomer secrecy, and private audit redaction."""
    w = _setup_world(apps)
    s = w["s"]
    room = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Calc Access Room",
                "created_by": w["ada"],
                "members": [w["ada"], w["cy"]],
            },
        )
    )["space_id"]
    root_id = _ok(
        s.post(f"/v1/spaces/{room}/messages", json={"author": w["ada"], "body": {"text": "Thread calc root"}})
    )["message_id"]
    with _db().tx() as conn:
        conn.execute("update message set label_ids = %s where message_id = %s", ([w["lbl_deal"]], root_id))
    tid = _ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": room,
                "requested_by": w["ada"],
                "agent_role": "m3_lead",
                "thread_root_id": root_id,
            },
        )
    )["task_id"]
    doc = {
        "title": "Secret Project Phoenix Model",
        "inputs": [{"name": "rev", "label": "Revenue", "default": 100, "unit": "$M"}],
        "formulas": [
            {"name": "doubled", "label": "Doubled", "formula": "rev * 2", "format": "currency", "unit": "$M"}
        ],
        "outputs": ["doubled"],
    }
    calc = _ok(s.post(f"/v1/tasks/{tid}/scenarios", json={"document": doc}))
    sid = calc["scenario_id"]
    assert w["lbl_deal"] in calc["label_ids"]

    _ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": w["ben"], "added_by": w["ada"]}))
    assert s.post(f"/v1/scenarios/{sid}/workbook-plan", json={"viewer": w["ben"]}).status_code == 404

    plan = _ok(s.post(f"/v1/scenarios/{sid}/workbook-plan", json={"viewer": w["ada"]}))
    assert plan["can_save"] is False
    assert "joined this room" in plan["save_reason"]

    audit_res = _ok(
        s.get(
            "/v1/audit/events",
            params={
                "actor": w["comp"],
                "stream": "scenario_export",
                "record_id": plan["export_id"],
                "limit": 50,
            },
        )
    )
    audit_events = (
        audit_res.get("items")
        if isinstance(audit_res, dict) and "items" in audit_res
        else audit_res.get("events", [])
    )
    match = [e for e in audit_events if e["record_id"] == plan["export_id"]]
    assert len(match) == 1
    rec = match[0]["record"]
    assert rec["scenario_id"] == sid and rec["exported_by"] == w["ada"]
    assert "Phoenix" not in str(rec) and "title" not in rec and "filename" not in rec

    _ok(s.delete(f"/v1/spaces/{room}/members/{w['cy']}"))
    assert s.post(f"/v1/scenarios/{sid}/workbook-plan", json={"viewer": w["cy"]}).status_code == 404


def test_mention_already_read_before_event_drain_does_not_resurrect_unread(apps):
    """If a user marks a room read before notification-events drains a mention, it stays read."""
    from session_svc.automation.jobs import run_job

    w = _setup_world(apps)
    s = w["s"]
    room = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Read Race Room",
                "created_by": w["ada"],
                "members": [w["ada"], w["ben"]],
            },
        )
    )["space_id"]
    while run_job(_db(), "notification-events"):
        pass
    mid = _ok(
        s.post(f"/v1/spaces/{room}/messages", json={"author": w["ada"], "body": {"text": f"hi @{w['ben']}"}})
    )["message_id"]
    _ok(s.post(f"/v1/spaces/{room}/read-state", json={"principal_id": w["ben"], "message_id": mid}))
    while run_job(_db(), "notification-events"):
        pass
    unread = _ok(s.get("/v1/unread", params={"principal_id": w["ben"]}))
    room_row = next((r for r in unread["rooms"] if r["space_id"] == room), {"unread": 0, "mentions": 0})
    assert room_row["unread"] == 0 and room_row["mentions"] == 0
    notifs = _ok(s.get("/v1/notifications", params={"principal_id": w["ben"]}))["items"]
    assert all(n["read"] for n in notifs)


def test_address_in_a_large_division_asks_once_for_everyone(apps):
    """Who can't read a thread is one question however many members there are, and gives the same answer as one by one."""
    import time

    from conclave_policy import viewer_permitted, who_cannot_read

    w = _setup_world(apps)
    s, t = w["s"], w["t"]
    div = _ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "division",
                "name": f"Big {t}",
                "created_by": w["ada"],
                "admission": [[w["g_open"]]],
            },
        )
    )["space_id"]
    crowd = [f"m3_p{i:04d}_{t}" for i in range(2000)]
    with _db().tx() as conn, conn.cursor() as cur:
        cur.executemany(
            "insert into principal (principal_id, display_name, barrier) values (%s, %s, 'public')",
            [(p, f"Person {i:04d}") for i, p in enumerate(crowd)],
        )
        cur.executemany(
            "insert into principal_group (principal_id, group_id) values (%s, %s)",
            [(p, w["g_open"]) for p in crowd] + [(p, w["g_deal"]) for p in crowd[::2]],
        )
        cur.executemany(
            "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1)",
            [(div, p) for p in crowd],
        )
    root = _ok(
        s.post(f"/v1/spaces/{div}/messages", json={"author": w["ada"], "body": {"text": "Deal root"}})
    )["message_id"]
    with _db().tx() as conn:
        conn.execute("update message set label_ids = %s where message_id = %s", ([w["lbl_deal"]], root))
        few = crowd[:6]
        assert who_cannot_read(conn, few, [w["lbl_deal"]]) == {
            p for p in few if w["lbl_deal"] not in viewer_permitted(conn, p)
        }
        assert who_cannot_read(conn, few, []) == set()
        assert who_cannot_read(conn, few, [2_000_000_000]) == set(few)

    ask = {"author": w["ada"], "text": "Reply", "to": "people", "thread_root_id": root}
    s.post(f"/v1/spaces/{div}/address", json=ask)
    took = []
    for _ in range(5):
        at = time.perf_counter()
        got = _ok(s.post(f"/v1/spaces/{div}/address", json=ask))
        took.append(time.perf_counter() - at)
    assert got["hidden_count"] == 1000 and len(got["hidden_from"]) == 100
    assert "and 998 others won't see this reply" in got["attachment_notice"]
    assert min(took) < 0.1, took
