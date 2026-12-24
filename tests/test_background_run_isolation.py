"""Background-run scope isolation (H4): non-chat tasks receive only what their scope allows."""

from __future__ import annotations

import uuid


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _tx():
    from session_svc.app import db

    return db.tx()


def test_background_run_does_not_receive_unscoped_room_memories_or_history(apps):
    s, p = apps["session"], apps["policy"]
    t = _tag()

    # Register a test-unique chat role and ensure extractor exists without clobbering shared roles
    chat_role = f"bg_chat_{t}"
    s.post(
        "/v1/agent-definitions",
        json={
            "role": chat_role,
            "version": 1,
            "tools": ["room_files.search", "room_files.read", "skills.load"],
            "delegates": [],
        },
    ).raise_for_status()
    with _tx() as conn:
        has_extractor = conn.execute(
            "select 1 from agent_definition where role = 'extractor' limit 1"
        ).fetchone()
    if not has_extractor:
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "extractor",
                "version": 1,
                "tools": ["room_files.search", "room_files.read"],
                "delegates": [],
            },
        ).raise_for_status()

    g_sec = f"bg_sec_{t}"
    s.post("/v1/groups", json={"group_id": g_sec, "display_name": g_sec, "allow_release": True}).raise_for_status()
    lbl_sec = p.post("/v1/labels:intern", json={"all_of": [g_sec], "any_of": []}).json()["label_id"]

    owner = f"bg_owner_{t}"
    s.post(
        "/v1/principals",
        json={"principal_id": owner, "display_name": "Bg Owner", "groups": [g_sec]},
    ).raise_for_status()

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"BgRoom {t}", "created_by": owner, "members": [owner]},
    ).json()["space_id"]

    # Seed a confidential pinned room memory and a chat message
    pin_secret = f"PINNED_CONFIDENTIAL_DEAL_NOTE_{t}"
    mem_id = s.post(
        f"/v1/spaces/{room}/memories",
        json={"created_by": owner, "title": "Deal Note", "body": pin_secret, "label_ids": [lbl_sec], "pinned": True},
    ).json()["memory_id"]
    chat_secret = f"CHAT_CONFIDENTIAL_LINE_{t}"
    s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": owner, "kind": "chat", "body": {"text": chat_secret}},
    ).raise_for_status()

    art_pub = s.post(
        f"/v1/spaces/{room}/uploads",
        json={
            "uploaded_by": owner,
            "uri": f"file:///tmp/bg_{t}.txt",
            "name": f"bg_{t}.txt",
            "kind": "text",
            "size_bytes": 20,
            "chunks": [{"ord": 0, "page": 1, "text": "Public doc"}],
            "post_message": False,
        },
    ).json()["artifact_id"]

    grid_id = s.post(
        f"/v1/spaces/{room}/grids",
        json={
            "created_by": owner,
            "title": f"BG Grid {t}",
            "questions": [{"title": "Q", "question": "Q?", "answer_type": "text"}],
            "artifact_ids": [art_pub],
        },
    ).json()["grid_id"]

    bg_task = None
    try:
        r_claim = s.post("/v1/launches/claim", json={"limit": 20})
        r_claim.raise_for_status()
        claimed = r_claim.json()
        bg_task = next(
            (c["task_id"] for c in claimed if s.get(f"/v1/tasks/{c['task_id']}").json().get("space_id") == room),
            None,
        )
        assert bg_task is not None

        # Background grid.row extractor (scope=['room_files.search', 'room_files.read']) must NOT receive
        # room memories, single-memory reads, skills, or chat history, and must NOT taint read_log.
        r_mem = s.get(f"/v1/tasks/{bg_task}/memories")
        assert r_mem.status_code == 200
        assert r_mem.json() == {"memories": [], "total_count": 0, "truncated": False}
        assert pin_secret not in r_mem.text

        r_one = s.get(f"/v1/tasks/{bg_task}/memories/{mem_id}")
        assert r_one.status_code == 403

        r_hist = s.get(f"/v1/tasks/{bg_task}/history")
        assert r_hist.status_code == 200
        assert r_hist.json() == {"turns": [], "truncated": False}
        assert chat_secret not in r_hist.text

        r_sk = s.get(f"/v1/tasks/{bg_task}/skills")
        assert r_sk.status_code == 200
        assert r_sk.json() == []

        with _tx() as conn:
            tainted = conn.execute("select server, label_id from read_log where task_id = %s", (bg_task,)).fetchall()
        assert lbl_sec not in {r["label_id"] for r in tainted}
        assert not any(r["server"] in ("memory", "history", "skills") for r in tainted)

        # Meanwhile, a normal chat task in the same room STILL receives pinned memories & history
        chat_task = s.post(
            "/v1/tasks",
            json={"space_id": room, "requested_by": owner, "agent_role": chat_role},
        ).json()["task_id"]
        r_chat_mem = s.get(f"/v1/tasks/{chat_task}/memories")
        assert r_chat_mem.status_code == 200
        assert pin_secret in r_chat_mem.text
        r_chat_one = s.get(f"/v1/tasks/{chat_task}/memories/{mem_id}")
        assert r_chat_one.status_code == 200
        r_chat_hist = s.get(f"/v1/tasks/{chat_task}/history")
        assert r_chat_hist.status_code == 200
        assert chat_secret in r_chat_hist.text
    finally:
        # Stop the grid so no queued launches leak into other tests sharing the database
        s.post(f"/v1/grids/{grid_id}/stop", json={"actor": owner})
