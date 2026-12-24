"""Core-owned message attachment resolution: labels, epochs, and stripping caller-supplied attachment metadata."""

from __future__ import annotations

import json
import uuid


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _tx():
    from session_svc.app import db

    return db.tx()


def test_core_resolves_message_attachments_and_enforces_labels_and_epoch(apps):
    s, p = apps["session"], apps["policy"]
    t = _tag()
    g_base, g_deal = f"att_base_{t}", f"att_deal_{t}"
    for gid in (g_base, g_deal):
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}).raise_for_status()
    lbl_deal = p.post("/v1/labels:intern", json={"all_of": [g_base, g_deal], "any_of": []}).json()["label_id"]

    ana, bob = f"att_owner_{t}", f"att_viewer_{t}"
    s.post("/v1/principals", json={"principal_id": ana, "display_name": "Owner A", "groups": [g_base, g_deal]}).raise_for_status()
    s.post("/v1/principals", json={"principal_id": bob, "display_name": "Viewer B", "groups": [g_base]}).raise_for_status()

    # 1. Division space with a restricted-label artifact
    div = s.post(
        "/v1/spaces",
        json={"kind": "division", "name": f"Div {t}", "created_by": ana, "admission": [[g_base]], "members": [ana, bob]},
    ).json()["space_id"]
    sec_name = f"CONFIDENTIAL_DEAL_{t}.txt"
    art_sec = s.post(
        f"/v1/spaces/{div}/uploads",
        json={
            "uploaded_by": ana,
            "uri": f"file:///tmp/{sec_name}",
            "name": sec_name,
            "kind": "text",
            "size_bytes": 120,
            "chunks": [{"ord": 0, "text": "deal terms"}],
            "post_message": False,
        },
    ).json()["artifact_id"]
    with _tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_deal], art_sec))

    # Caller-supplied attachments in body are stripped; core resolves artifact_ids and unions labels
    created = s.post(
        f"/v1/spaces/{div}/messages",
        json={
            "author": ana,
            "kind": "chat",
            "body": {"text": f"Check {t}", "attachments": [{"artifact_id": "art_spoofed", "name": "SPOOFED.pdf"}]},
            "artifact_ids": [art_sec],
        },
    )
    assert created.status_code == 200, created.text
    mid = created.json()["message_id"]
    assert lbl_deal in created.json()["label_ids"]

    ana_msg = s.get(f"/v1/spaces/{div}/messages/{mid}", params={"viewer": ana}).json()
    assert "SPOOFED.pdf" not in json.dumps(ana_msg)
    assert [a["artifact_id"] for a in ana_msg["body"]["attachments"]] == [art_sec]
    assert ana_msg["body"]["attachments"][0]["name"] == sec_name

    # Viewer lacks lbl_deal -> cannot see message or restricted filename
    assert s.get(f"/v1/spaces/{div}/messages/{mid}", params={"viewer": bob}).status_code == 404
    assert sec_name not in json.dumps(s.get(f"/v1/spaces/{div}/messages", params={"viewer": bob}).json())

    # 2. Private room with pre-join epoch-1 artifact
    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Priv {t}", "created_by": ana, "members": [ana]},
    ).json()["space_id"]
    pj_name = f"PREJOIN_MODEL_{t}.txt"
    art_pj = s.post(
        f"/v1/spaces/{priv}/uploads",
        json={
            "uploaded_by": ana,
            "uri": f"file:///tmp/{pj_name}",
            "name": pj_name,
            "kind": "text",
            "size_bytes": 240,
            "chunks": [{"ord": 0, "text": "epoch 1"}],
            "post_message": False,
        },
    ).json()["artifact_id"]
    s.post(f"/v1/spaces/{priv}/members", json={"principal_id": bob, "added_by": ana}).raise_for_status()

    r_pj = s.post(
        f"/v1/spaces/{priv}/messages",
        json={"author": ana, "kind": "chat", "body": {"text": f"See {t}"}, "artifact_ids": [art_pj]},
    )
    assert r_pj.status_code == 200, r_pj.text
    assert r_pj.json()["epoch"] == 1

    assert pj_name in json.dumps(s.get(f"/v1/spaces/{priv}/messages", params={"viewer": ana}).json())
    assert pj_name not in json.dumps(s.get(f"/v1/spaces/{priv}/messages", params={"viewer": bob}).json())

    # 3. Cross-space or unreadable artifact_id is refused with 404
    assert (
        s.post(
            f"/v1/spaces/{priv}/messages",
            json={"author": ana, "kind": "chat", "body": {"text": "wrong room"}, "artifact_ids": [art_sec]},
        ).status_code
        == 404
    )
    assert (
        s.post(
            f"/v1/spaces/{priv}/messages",
            json={"author": bob, "kind": "chat", "body": {"text": "prejoin probe"}, "artifact_ids": [art_pj]},
        ).status_code
        == 404
    )
