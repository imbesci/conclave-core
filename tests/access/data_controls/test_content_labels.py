from __future__ import annotations

import uuid

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_content_classification_uploads_chat_comments_memories_diagrams_and_reupload_closure(mp):
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]
    g_titan, g_folder_a, g_folder_b = mp["g_titan"], mp["g_folder_a"], mp["g_folder_b"]

    room_ab = cf.space(alice, name="Titan AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="General AC", kind="private", members=[carol])

    tc = mp["titan_code"]
    ok_chat = ok(
        s.post(
            f"/v1/spaces/{room_ab}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": f"Update on Project {tc} bid"}},
        ),
        200,
    )
    assert len(ok_chat["label_ids"]) == 1
    titan_lid = ok_chat["label_ids"][0]

    blk_chat = s.post(
        f"/v1/spaces/{room_ac}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Update on Project {tc} bid"}},
    )
    assert blk_chat.status_code == 403
    assert "titan" not in blk_chat.text.lower() and "carol" not in blk_chat.text.lower()

    mip_ok = ok(
        _upload(
            s,
            room_ab,
            alice,
            name="cim.pdf",
            text="Clean text",
            sensitivity_labels=[f"guid-titan-{mp['tag']}|Confidential - {tc}"],
        ),
        201,
    )
    assert titan_lid in mip_ok["label_ids"]
    assert (
        _upload(
            s, room_ac, alice, name="cim2.pdf", text="Clean text", sensitivity_labels=[f"Confidential - {tc}"]
        ).status_code
        == 403
    )
    assert (
        _upload(
            s,
            room_ab,
            alice,
            name="unmapped.pdf",
            text="Clean text",
            sensitivity_labels=["Top Secret Unmapped"],
        ).status_code
        == 403
    )

    fld_ok = ok(
        _upload(
            s,
            room_ab,
            alice,
            name="share.pdf",
            text="Folder doc",
            source_any_of_groups=[g_folder_a, g_folder_b],
        ),
        201,
    )
    assert len(fld_ok["label_ids"]) == 1
    assert (
        _upload(
            s,
            room_ac,
            alice,
            name="share2.pdf",
            text="Folder doc",
            source_any_of_groups=[g_folder_a, g_folder_b],
        ).status_code
        == 403
    )

    pending = ok(_upload(s, room_ac, alice, name="large_scan.pdf", text_pending=True), 201)
    aid_pending = pending["artifact_id"]
    claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
    while claimed and claimed["artifact_id"] != aid_pending:
        ok(s.post(f"/v1/file-text/{claimed['artifact_id']}/finish", json={"claim": claimed["claim"]}), 200)
        claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
    assert claimed and claimed["artifact_id"] == aid_pending
    ok(
        s.post(
            f"/v1/file-text/{aid_pending}/sections",
            json={
                "claim": claimed["claim"],
                "from_ord": 0,
                "sections": [{"page": 1, "text": f"Confidential Project {tc} valuation"}],
            },
        ),
        200,
    )
    ok(s.post(f"/v1/file-text/{aid_pending}/finish", json={"claim": claimed["claim"]}), 200)
    assert s.get(f"/v1/spaces/{room_ac}/uploads/{aid_pending}", params={"viewer": alice}).status_code == 200
    assert s.get(f"/v1/spaces/{room_ac}/uploads/{aid_pending}", params={"viewer": carol}).status_code == 404
    carol_msgs = ok(s.get(f"/v1/spaces/{room_ac}/messages", params={"viewer": carol}), 200)
    assert all(m["message_id"] != pending["message_id"] for m in carol_msgs)

    sha_secret = f"sha256:{uuid.uuid4().hex}"
    ok(
        _upload(
            s,
            room_ab,
            alice,
            name="model.pdf",
            text="Clean numbers only",
            sha=sha_secret,
            label_groups=[g_titan],
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{room_ab}/members", json={"principal_id": carol, "added_by": alice}), 200)
    reup = _upload(
        s, room_ab, alice, name="model-copy.pdf", text="Clean numbers only", sha=sha_secret, text_pending=True
    )
    assert reup.status_code == 403

    clean_art = ok(_upload(s, room_ac, alice, name="clean.pdf", text="General industry note"), 201)[
        "artifact_id"
    ]
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{clean_art}/comments",
            json={"author": alice, "body": f"Compare this with Project {tc}"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/memories",
            json={"created_by": alice, "title": "Deal memo", "body": f"Project {tc} target price is $500M"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/diagrams",
            json={"created_by": alice, "title": f"Project {tc} Org Chart"},
        ).status_code
        == 403
    )
