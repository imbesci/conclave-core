"""Thread-root visibility across REST reads, actions, activity counts, inbox, and live streams.

A late joiner in a private room or a member lacking the root message's labels must never learn that an
older or restricted thread exists — not via single-message fetches, sharing, verification, desk sign-off,
citations, task listings/details, lineage, monitor drafts, pins, releases, peer approvals, room activity
dots/counts, typing indicators, or live token streams/snapshots.
"""

from __future__ import annotations

import asyncio
import json
import uuid


def _tx():
    from session_svc.app import db

    return db.tx()


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _seed_user(s, pid: str, name: str, *, groups: list[str] | None = None) -> None:
    s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": name, "groups": groups or [], "barrier": "public"},
    ).raise_for_status()


def _seed_group(s, gid: str) -> None:
    s.post("/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}).raise_for_status()


def _intern_label(p, groups: list[str]) -> int:
    return p.post("/v1/labels:intern", json={"all_of": groups, "any_of": []}).json()["label_id"]


def _ensure_role(s, role: str) -> str:
    s.post(
        "/v1/agent-definitions",
        json={
            "role": role,
            "version": 1,
            "tools": ["room_files.*", "store1.*", "docs.*", "crm.*", "artifacts.*", "actions.email_send"],
            "description": f"test {role}",
        },
    ).raise_for_status()
    return role


def test_prejoin_and_restricted_thread_replies_and_tasks_hidden_everywhere(apps):
    s, p = apps["session"], apps["policy"]
    t = _tag()
    role = _ensure_role(s, f"lead_tv_{t}")
    alice, carol = f"alice_{t}", f"carol_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, carol, "Carol")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Deal {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    carol_ps = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "Carol", "created_by": carol},
    ).json()["space_id"]

    # Epoch 1: Alice posts root M1
    m1 = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Pre-join root {t}"}},
    ).json()["message_id"]

    # Epoch 2: Carol joins (joined_epoch = 2; M1 is hidden from Carol)
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()
    assert s.get(f"/v1/spaces/{room}/messages", params={"viewer": carol, "thread_root_id": m1}).status_code == 404

    before_room = next(
        sp for sp in s.get("/v1/spaces", params={"principal_id": carol}).json() if sp["space_id"] == room
    )
    assert before_room["active_tasks"] == 0
    assert before_room["pending_approvals"] == 0
    assert before_room["activity_state"] == "idle"
    assert before_room["last_agent_at"] is None
    baseline_activity = before_room["last_activity_at"]

    # Epoch 2: Alice replies in M1's thread (reply M2 has epoch = 2, mentions Carol!)
    reply_secret = f"SECRET_PREJOIN_THREAD_REPLY_{t}"
    m2 = s.post(
        f"/v1/spaces/{room}/messages",
        json={
            "author": alice,
            "kind": "chat",
            "body": {"text": f"@Carol {reply_secret}"},
            "thread_root_id": m1,
        },
    ).json()["message_id"]

    # Epoch 2: Alice starts an active agent task T2 in M1's thread with a pending peer approval, read_log,
    # answer M3, and content_check.
    task_id = s.post(
        "/v1/tasks",
        json={"space_id": room, "requested_by": alice, "agent_role": role, "thread_root_id": m1},
    ).json()["task_id"]
    m3 = s.post(
        f"/v1/spaces/{room}/messages",
        json={
            "author": "lead",
            "kind": "agent",
            "body": {"text": f"SECRET_AGENT_THREAD_ANS_{t}"},
            "task_id": task_id,
            "thread_root_id": m1,
        },
    ).json()["message_id"]

    apr_id = f"apr_pj_{t}"
    from session_svc.live import hub
    from session_svc.verification import text_digest

    with _tx() as conn:
        lbl_empty = conn.execute("select label_id from label where all_of = '{}' and any_of = '{}' limit 1").fetchone()
        lbl_id = lbl_empty["label_id"] if lbl_empty else _intern_label(p, [])
        conn.execute(
            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
               values (%s, %s, %s, 'store1', %s, %s)""",
            (task_id, task_id, lbl_id, f"rec_{t}", json.dumps({"title": f"SECRET_SOURCE_{t}", "text": "ebitda 99m"})),
        )
        chk_id = f"chk_pj_{t}"
        conn.execute(
            """insert into content_check
                 (check_id, subject_kind, subject_id, space_id, epoch, label_ids, content_sha256, status, claims_total, claims_passed, current)
               values (%s, 'message', %s, %s, 2, '{}', %s, 'done', 1, 1, true)""",
            (chk_id, m3, room, text_digest(f"SECRET_AGENT_THREAD_ANS_{t}")),
        )
        conn.execute(
            """insert into content_claim
                 (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
               values (%s, 1, 0, 10, 'figure', %s, '', 'supported', 'rule', '[]', '[]', '')""",
            (chk_id, f"SECRET_THREAD_CLAIM_{t}"),
        )
        conn.execute(
            """insert into approval
                 (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage)
               values (%s, %s, %s, 'actions.email_send', %s, '{}', 'pending', %s, 0)""",
            (apr_id, task_id, alice, f"dig_pj_{t}", json.dumps([{"stage": 1, "role": "peer", "status": "pending"}])),
        )

    # (a) Direct get_message & page around
    assert s.get(f"/v1/spaces/{room}/messages/{m2}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/spaces/{room}/messages/{m3}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/spaces/{room}/messages/page", params={"viewer": carol, "around": m2}).status_code == 404
    assert s.get(f"/v1/spaces/{room}/messages/{m2}", params={"viewer": alice}).status_code == 200

    # (b) share_message & request_release & pin memory
    assert (
        s.post(f"/v1/messages/{m3}/share", json={"target_space_id": carol_ps, "shared_by": carol}).status_code == 404
    )
    assert (
        s.post(
            "/v1/releases",
            json={
                "source_message_id": m3,
                "target_space_id": carol_ps,
                "requested_by": carol,
                "redacted_text": "redacted",
                "justification": "attempt",
            },
        ).status_code
        == 404
    )
    assert (
        s.post(
            f"/v1/spaces/{room}/memories",
            json={"created_by": carol, "source_message_id": m3, "pinned": True},
        ).status_code
        == 404
    )
    assert (
        s.post(
            f"/v1/spaces/{room}/memories",
            json={"created_by": carol, "task_id": task_id, "body": "attempt", "pinned": True},
        ).status_code
        == 404
    )

    # (c) verification endpoints (message + room summary)
    assert s.get(f"/v1/messages/{m3}/verification", params={"viewer": carol}).status_code == 404
    r_sv = s.get(f"/v1/spaces/{room}/verification", params={"viewer": carol, "message_ids": m3})
    assert r_sv.status_code == 200
    assert m3 not in (r_sv.json().get("messages") or {})

    # (d) desk-approval on hidden thread answer
    assert (
        s.post(
            "/v1/desk-approvals",
            json={"principal_id": carol, "subject_kind": "message", "subject_id": m3, "note": "approved"},
        ).status_code
        == 404
    )

    # (e) citations endpoint on hidden thread task & message
    assert (
        s.get(
            "/v1/citations",
            params={"viewer": carol, "task_id": task_id, "server": "store1", "object_ref": f"rec_{t}"},
        ).status_code
        == 404
    )
    assert (
        s.get(
            "/v1/citations",
            params={"viewer": carol, "message_id": m3, "server": "store1", "object_ref": f"rec_{t}"},
        ).status_code
        == 404
    )
    assert (
        s.get(
            "/v1/citations",
            params={"viewer": alice, "task_id": task_id, "server": "store1", "object_ref": f"rec_{t}"},
        ).status_code
        == 200
    )

    # (f) list_space_tasks, get_task, get_task_details
    r_tasks = s.get(f"/v1/spaces/{room}/tasks", params={"viewer": carol})
    assert r_tasks.status_code == 200
    assert all(x["task_id"] != task_id for x in r_tasks.json())
    assert s.get(f"/v1/tasks/{task_id}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/tasks/{task_id}/details", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/tasks/{task_id}/details", params={"viewer": alice}).status_code == 200

    # (g) lineage endpoint (message, task, approval)
    assert s.get("/v1/lineage", params={"viewer": carol, "message_id": m3}).status_code == 404
    assert s.get("/v1/lineage", params={"viewer": carol, "task_id": task_id}).status_code == 404
    assert s.get("/v1/lineage", params={"viewer": carol, "approval_id": apr_id}).status_code == 404
    assert s.get("/v1/lineage", params={"viewer": alice, "message_id": m3}).status_code == 200

    # (h) monitor draft from hidden pre-join thread agent reply m3
    assert (
        s.post(
            f"/v1/spaces/{room}/monitor-drafts",
            json={"requested_by": carol, "request": "watch", "message_id": m3},
        ).status_code
        == 404
    )

    # (i) room activity dot/counts, inbox, and peer approval visibility
    after_room = next(
        sp for sp in s.get("/v1/spaces", params={"principal_id": carol}).json() if sp["space_id"] == room
    )
    assert after_room["active_tasks"] == 0
    assert after_room["pending_approvals"] == 0
    assert after_room["activity_state"] == "idle"
    assert after_room["last_agent_at"] is None
    assert after_room["last_activity_at"] == baseline_activity

    alice_room = next(
        sp for sp in s.get("/v1/spaces", params={"principal_id": alice}).json() if sp["space_id"] == room
    )
    assert alice_room["active_tasks"] == 1
    assert alice_room["pending_approvals"] == 1
    assert alice_room["activity_state"] == "needs_input"

    carol_inbox = s.get("/v1/inbox", params={"principal_id": carol}).json()
    assert carol_inbox["finished"] == []
    assert all(x["message_id"] != m2 for x in carol_inbox["mentions"])
    assert all(x["approval_id"] != apr_id for x in carol_inbox["approvals"])
    carol_notifs = s.get("/v1/notifications", params={"principal_id": carol}).json()["items"]
    assert all(m3 not in (n.get("link") or "") for n in carol_notifs)
    assert all(
        x["approval_id"] != apr_id
        for x in s.get("/v1/approvals", params={"principal_id": carol}).json()
    )
    assert (
        s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": carol, "allow": True}).status_code == 403
    )

    # (j) live stream snapshots & SSE delivery: push_task_stream stamps effective root epoch/labels
    s.post(
        f"/v1/tasks/{task_id}/stream",
        json={"kind": "token", "seq": 1, "delta": f"SECRET_LIVE_TOKEN_{t}"},
    ).raise_for_status()
    assert not any(
        snap.get("task_id") == task_id
        for snap in hub.active_snapshots(room, min_epoch=2, private=True)
    )
    assert any(
        snap.get("task_id") == task_id and f"SECRET_LIVE_TOKEN_{t}" in snap.get("text", "")
        for snap in hub.active_snapshots(room, min_epoch=1, private=True)
    )

    # (k) Restricted-label thread root: Carol lacks lbl_sec_t -> reply, task, and live stream all hidden
    g_sec_t = f"tsec_{t}"
    _seed_group(s, g_sec_t)
    lbl_sec_t = _intern_label(p, [g_sec_t])
    with _tx() as conn:
        conn.execute("insert into principal_group (principal_id, group_id) values (%s, %s)", (alice, g_sec_t))
    m_sec_root = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": "lead", "kind": "agent", "body": {"text": f"Restricted root {t}"}},
    ).json()["message_id"]
    with _tx() as conn:
        conn.execute("update message set label_ids = %s where message_id = %s", ([lbl_sec_t], m_sec_root))
    m_sec_reply = s.post(
        f"/v1/spaces/{room}/messages",
        json={
            "author": alice,
            "kind": "chat",
            "body": {"text": f"SECRET_RESTRICTED_THREAD_REPLY_{t}"},
            "thread_root_id": m_sec_root,
        },
    ).json()["message_id"]
    t_sec = s.post(
        "/v1/tasks",
        json={"space_id": room, "requested_by": alice, "agent_role": role, "thread_root_id": m_sec_root},
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t_sec}/stream",
        json={"kind": "token", "seq": 1, "delta": f"SECRET_LABEL_LIVE_TOKEN_{t}"},
    ).raise_for_status()

    assert s.get(f"/v1/spaces/{room}/messages", params={"viewer": carol, "thread_root_id": m_sec_root}).status_code == 404
    assert s.get(f"/v1/spaces/{room}/messages/{m_sec_reply}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/tasks/{t_sec}", params={"viewer": carol}).status_code == 404
    assert not any(
        snap.get("task_id") == t_sec
        for snap in hub.active_snapshots(room, min_epoch=2, permitted=set(), private=True)
    )
    assert any(
        snap.get("task_id") == t_sec
        for snap in hub.active_snapshots(room, min_epoch=2, permitted={lbl_sec_t}, private=True)
    )

    # Clear ephemeral hub drafts so later tests see a clean hub
    hub.clear_task(room, task_id, 2, terminal=True)
    hub.clear_task(room, t_sec, 2, terminal=True)


def test_live_sse_stream_filters_hidden_thread_tokens_typing_and_events(apps):
    """End-to-end async SSE test: late joiner receives zero frames for hidden thread tokens, typing, or replies."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_sse_{t}")
    alice, carol = f"alice_sse_{t}", f"carol_sse_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, carol, "Carol")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"LiveThread {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    m1 = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Epoch 1 root {t}"}},
    ).json()["message_id"]
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()

    task_hidden = s.post(
        "/v1/tasks",
        json={"space_id": room, "requested_by": alice, "agent_role": role, "thread_root_id": m1},
    ).json()["task_id"]
    # Seed a draft BEFORE Carol connects to prove initial snapshots are also filtered.
    s.post(
        f"/v1/tasks/{task_hidden}/stream",
        json={"kind": "token", "seq": 1, "delta": f"HIDDEN_INIT_SNAP_{t}"},
    ).raise_for_status()

    async def _run_sse() -> tuple[list[dict], list[dict]]:
        from session_svc.app import db
        from session_svc.live import hub
        from session_svc.realtime_api import build_realtime_router

        rt = build_realtime_router(db)
        live_ep = next(
            r.endpoint
            for r in rt.routes
            if getattr(r, "path", None) == "/v1/spaces/{space_id}/live-stream"
        )
        carol_resp = await live_ep(room, viewer=carol)
        alice_resp = await live_ep(room, viewer=alice)
        carol_it = carol_resp.body_iterator
        alice_it = alice_resp.body_iterator

        carol_events: list[dict] = []
        alice_events: list[dict] = []

        async def _drain(it, bucket: list[dict], stop_marker: str) -> None:
            async for chunk in it:
                text = chunk.decode() if isinstance(chunk, bytes) else str(chunk)
                for line in text.splitlines():
                    if line.startswith("data: "):
                        ev = json.loads(line[6:])
                        bucket.append(ev)
                        if stop_marker in json.dumps(ev):
                            return

        carol_task = asyncio.create_task(_drain(carol_it, carol_events, f"VISIBLE_MARKER_{t}"))
        alice_task = asyncio.create_task(_drain(alice_it, alice_events, f"VISIBLE_MARKER_{t}"))
        await asyncio.sleep(0.05)

        # 1. Hidden thread live token (via REST + direct hub fallback without _vis_epoch)
        s.post(
            f"/v1/tasks/{task_hidden}/stream",
            json={"kind": "token", "seq": 2, "delta": f"HIDDEN_LIVE_DELTA_{t}"},
        ).raise_for_status()
        hub.publish_stream(
            space_id=room,
            task_id=task_hidden,
            epoch=2,
            kind="token",
            seq=3,
            delta=f"HIDDEN_DIRECT_HUB_{t}",
            thread_root_id=m1,
        )
        # 2. Hidden thread typing indicator
        s.post(
            f"/v1/spaces/{room}/typing",
            json={"principal_id": alice, "typing": True, "thread_root_id": m1},
        ).raise_for_status()
        # 3. Hidden thread chat reply (space_event)
        s.post(
            f"/v1/spaces/{room}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": f"HIDDEN_REPLY_{t}"}, "thread_root_id": m1},
        ).raise_for_status()
        # 4. Visible epoch-2 sentinel stream event so both drains finish deterministically
        task_vis = s.post(
            "/v1/tasks",
            json={"space_id": room, "requested_by": alice, "agent_role": role},
        ).json()["task_id"]
        s.post(
            f"/v1/tasks/{task_vis}/stream",
            json={"kind": "token", "seq": 1, "delta": f"VISIBLE_MARKER_{t}"},
        ).raise_for_status()

        await asyncio.wait_for(asyncio.gather(carol_task, alice_task), timeout=5.0)
        await carol_it.aclose()
        await alice_it.aclose()
        hub.clear_task(room, task_hidden, 2, terminal=True)
        hub.clear_task(room, task_vis, 2, terminal=True)
        return carol_events, alice_events

    carol_events, alice_events = asyncio.run(_run_sse())
    carol_dump = json.dumps(carol_events)
    alice_dump = json.dumps(alice_events)

    # Alice sees the hidden thread's snapshot, live delta, and typing indicator.
    assert f"HIDDEN_INIT_SNAP_{t}" in alice_dump
    assert f"HIDDEN_LIVE_DELTA_{t}" in alice_dump
    assert any(
        ev.get("type") == "typing" and any(tp.get("thread_root_id") == m1 for tp in ev.get("typers", []))
        for ev in alice_events
    )

    # Carol sees NONE of them — not snapshot, not live delta, not direct hub push, not typing, not space_event!
    assert f"HIDDEN_INIT_SNAP_{t}" not in carol_dump
    assert f"HIDDEN_LIVE_DELTA_{t}" not in carol_dump
    assert f"HIDDEN_DIRECT_HUB_{t}" not in carol_dump
    assert m1 not in carol_dump
    assert task_hidden not in carol_dump
    assert not any(ev.get("type") == "space_event" and ev.get("kind") == "message" for ev in carol_events)
    assert f"VISIBLE_MARKER_{t}" in carol_dump
