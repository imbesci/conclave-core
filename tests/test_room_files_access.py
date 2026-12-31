"""Room file search access control (M1): no cross-space, pre-join, or restricted-label file_text status oracle."""

from __future__ import annotations

import uuid


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _tx():
    from session_svc.app import db

    return db.tx()


def test_room_files_search_does_not_leak_unreadable_artifact_text_status(apps):
    s, p = apps["session"], apps["policy"]
    t = _tag()

    role = f"rf_role_{t}"
    s.post(
        "/v1/agent-definitions",
        json={"role": role, "version": 1, "tools": ["room_files.search", "room_files.read"], "delegates": []},
    ).raise_for_status()

    g_base, g_sec = f"rf_base_{t}", f"rf_sec_{t}"
    for gid in (g_base, g_sec):
        s.post(
            "/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}
        ).raise_for_status()
    lbl_sec = p.post("/v1/labels:intern", json={"all_of": [g_base, g_sec], "any_of": []}).json()["label_id"]

    u1, u2 = f"rf_u1_{t}", f"rf_u2_{t}"
    s.post(
        "/v1/principals", json={"principal_id": u1, "display_name": "RF One", "groups": [g_base, g_sec]}
    ).raise_for_status()
    s.post(
        "/v1/principals", json={"principal_id": u2, "display_name": "RF Two", "groups": [g_base]}
    ).raise_for_status()

    room_a = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"RFA {t}", "created_by": u1, "members": [u1]},
    ).json()["space_id"]
    room_b = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"RFB {t}", "created_by": u2, "members": [u2]},
    ).json()["space_id"]

    art_prejoin = s.post(
        f"/v1/spaces/{room_a}/uploads",
        json={
            "uploaded_by": u1,
            "uri": f"file:///tmp/prejoin_{t}.pdf",
            "name": f"prejoin_{t}.pdf",
            "kind": "pdf",
            "size_bytes": 500,
            "text_pending": True,
            "notice": f"PREJOIN_NOTICE_{t}",
            "post_message": False,
        },
    ).json()["artifact_id"]

    s.post(f"/v1/spaces/{room_a}/members", json={"principal_id": u2, "added_by": u1}).raise_for_status()

    art_foreign = s.post(
        f"/v1/spaces/{room_b}/uploads",
        json={
            "uploaded_by": u2,
            "uri": f"file:///tmp/foreign_{t}.pdf",
            "name": f"foreign_{t}.pdf",
            "kind": "pdf",
            "size_bytes": 500,
            "text_pending": True,
            "notice": f"FOREIGN_NOTICE_{t}",
            "post_message": False,
        },
    ).json()["artifact_id"]

    art_restricted = s.post(
        f"/v1/spaces/{room_a}/uploads",
        json={
            "uploaded_by": u1,
            "uri": f"file:///tmp/restricted_{t}.pdf",
            "name": f"restricted_{t}.pdf",
            "kind": "pdf",
            "size_bytes": 500,
            "text_pending": True,
            "notice": f"RESTRICTED_NOTICE_{t}",
            "post_message": False,
        },
    ).json()["artifact_id"]
    with _tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_restricted))

    art_readable = s.post(
        f"/v1/spaces/{room_a}/uploads",
        json={
            "uploaded_by": u1,
            "uri": f"file:///tmp/readable_{t}.pdf",
            "name": f"readable_{t}.pdf",
            "kind": "pdf",
            "size_bytes": 500,
            "text_pending": True,
            "notice": f"READABLE_NOTICE_{t}",
            "post_message": False,
        },
    ).json()["artifact_id"]

    tid = s.post("/v1/tasks", json={"space_id": room_a, "requested_by": u1, "agent_role": role}).json()[
        "task_id"
    ]

    for hidden_id, hidden_notice in (
        (art_foreign, f"FOREIGN_NOTICE_{t}"),
        (art_prejoin, f"PREJOIN_NOTICE_{t}"),
        (art_restricted, f"RESTRICTED_NOTICE_{t}"),
    ):
        r = s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "", "artifact_id": hidden_id})
        assert r.status_code == 200
        data = r.json()
        assert data == {"items": []}, f"Leaked status/notice for unreadable artifact {hidden_id}: {data}"
        assert hidden_notice not in r.text

    r_ok = s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "", "artifact_id": art_readable})
    assert r_ok.status_code == 200
    assert r_ok.json()["items"] == []
    assert r_ok.json()["text_state"] == "waiting"
    assert r_ok.json()["notice"] == f"READABLE_NOTICE_{t}"
