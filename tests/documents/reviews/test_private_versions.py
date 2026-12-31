from __future__ import annotations

from tests.conftest import ok
from tests.documents.reviews.helpers import (
    NOTE,
    TEXT,
    _add_member,
    _answer,
    _apply,
    _claim_review,
    _comment,
    _detail,
    _edit,
    _make,
    _review,
    _room,
    _stored,
)


def test_stored_html_and_office_reviews_run_full_document_dlp(apps, world):
    """Applying edits to stored HTML/text files and Office files runs full-document DLP on the finished text."""
    from session_svc.app import db
    from session_svc.files.stored_files import StoredFile, save_artifact

    s = apps["session"]
    room = _room(s, world, "ada")
    with db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        html_art = save_artifact(
            conn,
            StoredFile(
                uri=f"file:///tmp/rev_{world['tag']}.html",
                name="memo.html",
                kind="html",
                size_bytes=40,
                chunks=[{"page": 1, "heading": "Body", "text": "<p>Key: AKIA__SUFFIX__</p>"}],
            ),
            space=space,
            saved_by=world["ada"],
            title="Memo HTML",
        )
    cmt = _comment(s, room, html_art["artifact_id"], world["ada"], "Fill in the suffix", {}).json()
    rev = _apply(
        s,
        room,
        html_art["artifact_id"],
        world["ada"],
        [cmt["comment_id"]],
        content="<p>Key: AKIA__SUFFIX__</p>",
    ).json()
    _answer(
        s,
        rev["review_id"],
        [{"comment": 1, "edits": [{"ref": "L1", "old": "__SUFFIX__", "new": "IOSFODNN7EXAMPLE"}]}],
    )
    (job,) = _claim_review(s, rev["review_id"])
    applied = s.post(
        f"/v1/reviews/{rev['review_id']}/apply-text",
        json={"attempt": job["attempt"], "content": "<p>Key: AKIA__SUFFIX__</p>"},
    )
    assert applied.status_code in (400, 422) and "AKIAIOSFODNN7EXAMPLE" not in applied.text

    doc_art = _stored(s, room, world["ada"], "brief.docx", "docx")["artifact_id"]
    c2 = _comment(
        s,
        room,
        doc_art,
        world["ada"],
        "Fill key suffix",
        {"kind": "paragraph", "ref": "p1", "quote": "__SUFFIX__"},
    ).json()
    rev2 = _apply(
        s,
        room,
        doc_art,
        world["ada"],
        [c2["comment_id"]],
        blocks=[{"ref": "p1", "text": "Key: AKIA__SUFFIX__"}],
    ).json()
    _answer(
        s,
        rev2["review_id"],
        [{"comment": 1, "edits": [{"ref": "p1", "old": "__SUFFIX__", "new": "IOSFODNN7EXAMPLE"}]}],
    )
    (job2,) = _claim_review(s, rev2["review_id"])
    res2 = s.post(
        f"/v1/reviews/{rev2['review_id']}/applied",
        json={
            "attempt": job2["attempt"],
            "changes": [
                {
                    "comment_id": c2["comment_id"],
                    "status": "applied",
                    "place": "p1",
                    "before": "__SUFFIX__",
                    "after": "IOSFODNN7EXAMPLE",
                }
            ],
            "file": {
                "uri": f"file:///tmp/rev2_{world['tag']}.docx",
                "name": "brief.docx",
                "kind": "docx",
                "size_bytes": 120,
                "chunks": [{"page": 1, "heading": "Body", "text": "Key: AKIAIOSFODNN7EXAMPLE"}],
            },
        },
    ).json()
    assert res2["status"] == "failed" and res2["artifact_id"] is None
    end2 = _review(s, room, rev2["review_id"], world["ada"])
    assert end2["status"] == "failed" and "credential" in (end2["error"] or "").lower()


def test_private_room_new_versions_preserve_base_epoch_across_edits_uploads_and_consumers(apps, world):
    """Leftover #13: after someone joins a private room, existing members can keep editing and uploading new versions
    of older files, keeping the base epoch on the version, message, notifications, search, unread, activity, and conflicts."""
    from session_svc.app import db
    from session_svc.automation.jobs import run_job
    from session_svc.notifications.morning_brief.building import build_brief

    s, f, tag = apps["session"], world["f"], world["tag"]
    room = _room(s, world, "ada", "bo")
    token_edit, token_upload = f"ZEPHYR_DIRECT_{tag}", f"ZEPHYR_UPLOAD_{tag}"

    doc_id = _make(s, room, world["ada"], NOTE, "markdown", "Prejoin Memo")["artifact_id"]
    up_id = _stored(s, room, world["ada"], "Prejoin Deck.docx", "docx")["artifact_id"]

    _add_member(s, room, world["cy"], world["ada"])
    for who in (world["bo"], world["cy"]):
        ok(s.post(f"/v1/spaces/{room}/read-state", json={"principal_id": who}))
    cy_activity_before = next(
        sp["last_activity_at"]
        for sp in s.get("/v1/spaces", params={"principal_id": world["cy"]}).json()
        if sp["space_id"] == room
    )
    run_job(db, "notification-events")

    v2 = ok(
        _edit(
            s,
            room,
            doc_id,
            world["ada"],
            NOTE + f"\n{token_edit}\n",
            note=f"Updated @{world['bo']} @{world['cy']}",
        ),
        201,
    )
    assert v2["version"] == 2 and v2["epoch"] == 1
    stale = _edit(s, room, doc_id, world["bo"], NOTE + "\nBo's conflicting line\n")
    assert stale.status_code == 409 and stale.json()["detail"]["artifact_id"] == v2["artifact_id"]

    up_v2 = ok(
        s.post(
            f"/v1/spaces/{room}/artifacts/{up_id}/versions",
            json={
                "uploaded_by": world["ada"],
                "uri": f"file:///tmp/up_v2_{tag}.docx",
                "name": "Prejoin Deck.docx",
                "kind": "docx",
                "size_bytes": 128,
                "chunks": [{"ord": 0, "page": 1, "heading": "Summary", "text": f"New figure {token_upload}"}],
                "note": "Uploaded v2",
                "post_message": True,
                "only_if_latest": True,
            },
        ),
        201,
    )
    assert up_v2["version"] == 2 and up_v2["epoch"] == 1
    assert (
        s.post(
            f"/v1/spaces/{room}/artifacts/{up_id}/versions",
            json={
                "uploaded_by": world["bo"],
                "uri": f"file:///tmp/up_v2_stale_{tag}.docx",
                "name": "Prejoin Deck.docx",
                "kind": "docx",
                "size_bytes": 128,
                "chunks": [{"ord": 0, "page": 1, "heading": "Summary", "text": "stale"}],
                "only_if_latest": True,
            },
        ).status_code
        == 409
    )

    while run_job(db, "notification-events"):
        pass

    for viewer in (world["ada"], world["bo"]):
        det = ok(_detail(s, room, v2["artifact_id"], viewer), 200)
        assert [x["version"] for x in det["versions"]] == [2, 1]
        for tok, aid in ((token_edit, v2["artifact_id"]), (token_upload, up_v2["artifact_id"])):
            srch = s.post("/v1/search", params={"viewer": viewer}, json={"q": tok}).json()
            assert any(h["id"] == aid for g in srch["groups"] for h in g["items"])

    bo_unread = {
        r["space_id"]: r for r in s.get("/v1/unread", params={"principal_id": world["bo"]}).json()["rooms"]
    }
    cy_unread = {
        r["space_id"]: r for r in s.get("/v1/unread", params={"principal_id": world["cy"]}).json()["rooms"]
    }
    assert bo_unread[room]["unread"] >= 2 and bo_unread[room]["mentions"] >= 1
    assert cy_unread.get(room, {}).get("unread", 0) == 0 and cy_unread.get(room, {}).get("mentions", 0) == 0

    cy_activity_after = next(
        sp["last_activity_at"]
        for sp in s.get("/v1/spaces", params={"principal_id": world["cy"]}).json()
        if sp["space_id"] == room
    )
    assert cy_activity_after == cy_activity_before
    assert _detail(s, room, v2["artifact_id"], world["cy"]).status_code == 404
    assert _detail(s, room, up_v2["artifact_id"], world["cy"]).status_code == 404
    assert s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["cy"]}).json() == []
    assert [
        m
        for m in s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["cy"]}).json()
        if m["kind"] == "chat"
    ] == []
    for tok in (token_edit, token_upload):
        assert all(
            not g["items"]
            for g in s.post("/v1/search", params={"viewer": world["cy"]}, json={"q": tok}).json()["groups"]
        )
    with db.tx() as conn:
        cy_brief = build_brief(conn, world["cy"])
        assert token_edit not in str(cy_brief) and token_upload not in str(cy_brief)
        assert not conn.execute(
            "select 1 from notification where principal_id = %s and space_id = %s", (world["cy"], room)
        ).fetchone()

    ok(s.delete(f"/v1/spaces/{room}/members/{world['cy']}"))
    c_post = ok(_comment(s, room, v2["artifact_id"], world["bo"], "Change 4.2x to 4.9x", TEXT), 201)
    assert c_post["epoch"] == 1
    rid = _apply(s, room, v2["artifact_id"], world["ada"], [c_post["comment_id"]]).json()["review_id"]
    _answer(s, rid, [{"comment": 1, "edits": [{"ref": "L3", "old": "4.2x", "new": "4.9x"}]}])
    end = _review(s, room, rid, world["ada"])
    assert end["status"] == "done" and end["new_version"] == 3
    assert f.sql("select epoch from artifact where artifact_id = %s", end["new_artifact_id"])[0]["epoch"] == 1
