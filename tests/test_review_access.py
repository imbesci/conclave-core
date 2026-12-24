"""Tests for Finding 8: review apply_comments must enforce room-wide visibility on comments_on."""

from __future__ import annotations

import uuid


def _tx():
    from session_svc.app import db

    return db.tx()


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _seed_group(s, gid: str) -> None:
    s.post("/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}).raise_for_status()


def _seed_user(s, pid: str, name: str, *, groups: list[str] | None = None) -> None:
    s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": name, "groups": groups or [], "barrier": "public"},
    ).raise_for_status()


def _intern_label(p, groups: list[str]) -> int:
    return p.post("/v1/labels:intern", json={"all_of": groups, "any_of": []}).json()["label_id"]


def test_review_comments_on_refuses_prejoin_and_restricted_source_and_inherits_labels(apps):
    """Finding 8: Passing a pre-join PDF or a restricted-label PDF as comments_on returns 403 and
    never creates a room-wide agent_launch; a room-visible source still succeeds (201) and inherits labels."""
    s, p = apps["session"], apps["policy"]
    t = _tag()
    g_div = f"div_rev_{t}"
    g_sec = f"sec_rev_{t}"
    _seed_group(s, g_div)
    _seed_group(s, g_sec)
    alice, bob, carol = f"alice_{t}", f"bob_{t}", f"carol_{t}"
    _seed_user(s, alice, "Alice", groups=[g_div, g_sec])
    _seed_user(s, bob, "Bob", groups=[g_div])
    _seed_user(s, carol, "Carol", groups=[g_div])
    lbl_div = _intern_label(p, [g_div])
    lbl_sec = _intern_label(p, [g_sec])

    # (a) Private room: pre-join PDF passed as comments_on -> 403, zero agent_launch
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Review Leak Room {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    secret_title = f"Project_Falcon_Hostile_Bid_{t}.pdf"
    pdf_prejoin = s.post(
        "/v1/artifacts",
        json={
            "space_id": room,
            "epoch": 1,
            "label_ids": [],
            "uri": f"file:///tmp/falcon-{t}.pdf",
            "kind": "pdf",
            "name": secret_title,
            "title": secret_title,
            "uploaded_by": alice,
        },
    ).json()["artifact_id"]

    s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).raise_for_status()
    doc_v2 = s.post(
        "/v1/artifacts",
        json={
            "space_id": room,
            "epoch": 2,
            "label_ids": [],
            "uri": f"inline://doc-{t}.md",
            "kind": "markdown",
            "render_mode": "markdown",
            "name": f"PublicMemo_{t}.md",
            "title": f"Public Memo {t}",
            "inline_content": "# Overview\nDraft text for review.\n",
            "uploaded_by": alice,
        },
    ).json()["artifact_id"]
    cmt = s.post(
        f"/v1/spaces/{room}/artifacts/{doc_v2}/comments",
        json={"author": alice, "body": "Tighten wording.", "anchor": {}},
    )
    cmt.raise_for_status()
    cmt_id = cmt.json()["comment_id"]

    r_pre = s.post(
        f"/v1/spaces/{room}/artifacts/{doc_v2}/reviews",
        json={
            "actor": alice,
            "comment_ids": [cmt_id],
            "comments_on": pdf_prejoin,
            "content": "# Overview\nDraft text for review.\n",
        },
    )
    assert r_pre.status_code == 403, f"Expected 403 for pre-join comments_on, got {r_pre.status_code}: {r_pre.text}"
    with _tx() as conn:
        leaked = conn.execute(
            "select 1 from agent_launch where space_id = %s and prompt like %s",
            (room, f"%{secret_title}%"),
        ).fetchone()
    assert leaked is None

    # (b) Division room: restricted-label PDF (lbl_sec, unreadable by Bob) passed as comments_on -> 403
    div = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": f"Review Div {t}",
            "created_by": alice,
            "members": [alice, bob],
            "admission": [[g_div]],
        },
    ).json()["space_id"]
    pdf_sec = s.post(
        "/v1/artifacts",
        json={
            "space_id": div,
            "epoch": 1,
            "label_ids": [lbl_sec],
            "uri": f"file:///tmp/sec-{t}.pdf",
            "kind": "pdf",
            "name": f"Secret_{t}.pdf",
            "title": f"Secret {t}",
            "uploaded_by": alice,
        },
    ).json()["artifact_id"]
    pdf_ok = s.post(
        "/v1/artifacts",
        json={
            "space_id": div,
            "epoch": 1,
            "label_ids": [lbl_div],
            "uri": f"file:///tmp/ok-{t}.pdf",
            "kind": "pdf",
            "name": f"RoomBrief_{t}.pdf",
            "title": f"Room Brief {t}",
            "uploaded_by": alice,
        },
    ).json()["artifact_id"]
    div_doc = s.post(
        "/v1/artifacts",
        json={
            "space_id": div,
            "epoch": 1,
            "label_ids": [],
            "uri": f"inline://divdoc-{t}.md",
            "kind": "markdown",
            "render_mode": "markdown",
            "name": f"DivMemo_{t}.md",
            "title": f"Div Memo {t}",
            "inline_content": "# Notes\nDivision draft.\n",
            "uploaded_by": alice,
        },
    ).json()["artifact_id"]
    div_cmt = s.post(
        f"/v1/spaces/{div}/artifacts/{div_doc}/comments",
        json={"author": alice, "body": "Clarify Q4.", "anchor": {}},
    ).json()["comment_id"]

    r_sec = s.post(
        f"/v1/spaces/{div}/artifacts/{div_doc}/reviews",
        json={
            "actor": alice,
            "comment_ids": [div_cmt],
            "comments_on": pdf_sec,
            "content": "# Notes\nDivision draft.\n",
        },
    )
    assert r_sec.status_code == 403, f"Expected 403 for restricted comments_on, got {r_sec.status_code}: {r_sec.text}"

    # Positive check: room-visible PDF (lbl_div) succeeds and inherits lbl_div onto artifact_review.
    r_ok = s.post(
        f"/v1/spaces/{div}/artifacts/{div_doc}/reviews",
        json={
            "actor": alice,
            "comment_ids": [div_cmt],
            "comments_on": pdf_ok,
            "content": "# Notes\nDivision draft.\n",
        },
    )
    assert r_ok.status_code == 201, r_ok.text
    rvw_id = r_ok.json()["review_id"]
    with _tx() as conn:
        row = conn.execute("select label_ids from artifact_review where review_id = %s", (rvw_id,)).fetchone()
    assert lbl_div in (row["label_ids"] or [])
