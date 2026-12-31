from __future__ import annotations

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_governed_same_room_promote_for_artifact_thread_memory_grid_and_blocks(mp):
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]

    room = cf.space(alice, name="Promote Room", kind="private", members=[bob])
    clean_art = ok(_upload(s, room, alice, name="public_terms.pdf", text="Leverage covenant is 4.5x"), 201)[
        "artifact_id"
    ]
    titan_art = ok(
        _upload(
            s, room, alice, name="titan_terms.pdf", text=f"Project {mp['titan_code']} confidential terms"
        ),
        201,
    )["artifact_id"]
    root_msg = ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "Kickoff thread"}},
        ),
        200,
    )["message_id"]
    reply_msg = ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={
                "author": bob,
                "kind": "chat",
                "thread_root_id": root_msg,
                "body": {"text": "Agreed on 4.5x"},
            },
        ),
        200,
    )["message_id"]
    clean_mem = ok(
        s.post(
            f"/v1/spaces/{room}/memories",
            json={"created_by": alice, "title": "Covenant", "body": "Leverage cap 4.5x"},
        ),
        200,
    )["memory_id"]
    grid = ok(
        s.post(
            f"/v1/spaces/{room}/grids",
            json={
                "created_by": alice,
                "title": "Pre-join Grid",
                "artifact_ids": [clean_art],
                "questions": [{"title": "Leverage", "question": "What is the leverage covenant?"}],
            },
        ),
        201,
    )
    grid_id = grid["grid_id"]
    grid_meta = ok(s.get(f"/v1/grids/{grid_id}", params={"viewer": alice}), 200)
    grid_rows = ok(s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": alice}), 200)["rows"]
    row_id = grid_rows[0]["row_id"]
    col_id = grid_meta["columns"][0]["column_id"]
    ok(
        s.post(
            f"/v1/grids/{grid_id}/cells/{row_id}/{col_id}",
            json={"actor": alice, "action": "correct", "value": "4.5x max", "reason": "Verified"},
        ),
        200,
    )

    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}), 200)
    assert s.get(f"/v1/spaces/{room}/uploads/{clean_art}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/spaces/{room}/messages/{root_msg}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/grids/{grid_id}", params={"viewer": carol}).status_code == 404
    assert ok(s.get(f"/v1/spaces/{room}/memories", params={"viewer": carol}), 200) == []

    blk = s.post(
        f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "artifact", "item_id": titan_art}
    )
    assert blk.status_code == 403
    assert blk.json()["detail"]["error"] == "promote_blocked"
    assert "titan" not in blk.text.lower() and "carol" not in blk.text.lower()
    assert s.get(f"/v1/spaces/{room}/uploads/{titan_art}", params={"viewer": carol}).status_code == 404

    p_art = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "artifact", "item_id": clean_art}),
        200,
    )
    assert p_art["promoted"] is True and p_art["epoch"] == 2
    assert s.get(f"/v1/spaces/{room}/uploads/{clean_art}", params={"viewer": carol}).status_code == 200
    assert (
        ok(
            s.post(
                f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "artifact", "item_id": clean_art}
            ),
            200,
        )["already_current"]
        is True
    )

    assert (
        s.post(
            f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "message", "item_id": reply_msg}
        ).status_code
        == 409
    )
    p_thr = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "thread", "item_id": root_msg}),
        200,
    )
    assert p_thr["promoted"] is True and p_thr["promoted_count"] >= 2
    assert s.get(f"/v1/spaces/{room}/messages/{root_msg}", params={"viewer": carol}).status_code == 200
    assert s.get(f"/v1/spaces/{room}/messages/{reply_msg}", params={"viewer": carol}).status_code == 200

    p_mem = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "memory", "item_id": clean_mem}),
        200,
    )
    assert p_mem["promoted"] is True
    assert any(
        m["memory_id"] == clean_mem
        for m in ok(s.get(f"/v1/spaces/{room}/memories", params={"viewer": carol}), 200)
    )

    p_grid = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "grid", "item_id": grid_id}), 200
    )
    assert p_grid["promoted"] is True
    ok(s.get(f"/v1/grids/{grid_id}", params={"viewer": carol}), 200)
    carol_rows = ok(s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": carol}), 200)["rows"]
    assert carol_rows[0]["cells"][col_id]["text"] == "4.5x max"

    audits = cf.sql(
        "select record_id from audit_event where stream = 'room_promote' and record_id = any(%s)",
        [clean_art, root_msg, clean_mem, grid_id],
    )
    assert {r["record_id"] for r in audits} == {clean_art, root_msg, clean_mem, grid_id}
