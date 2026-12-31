from __future__ import annotations

import json

from tests.conftest import ok
from tests.documents.reviews.helpers import (
    CHART,
    NOTE,
    TEXT,
    _add_member,
    _comment,
    _comments,
    _detail,
    _edit,
    _make,
    _room,
    _stored,
)


def test_anchors_must_fit_the_document(apps, world):
    s = apps["session"]
    room = _room(s, world, "ada")
    memo = _make(s, room, world["ada"])["artifact_id"]
    chart = _make(s, room, world["ada"], json.dumps(CHART), "chart", "Leverage")["artifact_id"]
    book = _stored(s, room, world["ada"], "model.xlsx", "xlsx")["artifact_id"]
    word = _stored(s, room, world["ada"], "memo.docx", "docx")["artifact_id"]
    pdf = _stored(s, room, world["ada"], "memo.pdf", "pdf")["artifact_id"]
    for art, anchor, key, value in [
        (memo, TEXT, "quote", "Leverage was 4.2x"),
        (chart, {"kind": "chart", "series": "Net leverage", "point": "FY25"}, "quote", "Net leverage, FY25"),
        (book, {"kind": "cell", "sheet": "Model", "range": "$c$14:d20", "quote": "4.2"}, "range", "C14:D20"),
        (word, {"kind": "paragraph", "ref": "t0r1c2p0", "quote": "Total", "evil": "x"}, "evil", None),
        (pdf, {"kind": "page", "page": 3, "x": 0.1, "y": 0.2, "w": 0.3, "h": 0.1}, "x", 0.1),
        (pdf, {"kind": "file"}, "kind", "file"),
        (memo, {"ref": "Section 2"}, "ref", "Section 2"),
    ]:
        assert ok(_comment(s, room, art, world["ada"], "ok", anchor), 201)["anchor"].get(key) == value
    for art, anchor in [
        (memo, {"kind": "cell", "sheet": "Model", "range": "C14"}),
        (memo, {"kind": "text"}),
        (book, {"kind": "cell", "range": "C14"}),
        (book, {"kind": "cell", "sheet": "Model", "range": "14C"}),
        (word, {"kind": "paragraph", "ref": "../p1"}),
        (pdf, {"kind": "page", "page": 0}),
        (pdf, {"kind": "page", "page": 1, "x": 5, "y": 0, "w": 0, "h": 0}),
        (pdf, {"kind": "page", "page": True}),
        (chart, {"kind": "chart"}),
        (memo, {**TEXT, "quote": "x" * 1001}),
        (memo, {**TEXT, "quote": "a\x00b"}),
    ]:
        assert _comment(s, room, art, world["ada"], "no", anchor).status_code == 400, anchor


def test_replies_edit_delete_and_mentions(apps, world):
    s, f = apps["session"], world["f"]
    room = _room(s, world, "ada", "bo")
    art = _make(s, room, world["ada"])["artifact_id"]
    root = _comment(s, room, art, world["ada"], f"Check with @Bo {world['tag']}?", TEXT).json()
    assert root["mentions"] == [world["bo"]]
    reply = _comment(s, room, art, world["bo"], "It is 4.8x", reply_to=root["comment_id"]).json()
    nested = _comment(s, room, art, world["ada"], "Thanks", reply_to=reply["comment_id"]).json()
    assert nested["parent_comment_id"] == root["comment_id"]
    (c,) = _comments(s, room, art, world["bo"])
    assert [r["body"] for r in c["replies"]] == ["It is 4.8x", "Thanks"] and "label_ids" not in c

    told = f.sql(
        "select title, body, link from notification where principal_id = %s and kind = 'mention'", world["bo"]
    )
    assert any(art in t["link"] for t in told) and all("4.2" not in t["title"] for t in told)

    url = f"/v1/spaces/{room}/artifacts/{art}/comments"
    assert (
        s.patch(f"{url}/{root['comment_id']}", json={"actor": world["bo"], "body": "mine now"}).status_code
        == 403
    )
    assert s.delete(f"{url}/{root['comment_id']}", params={"actor": world["bo"]}).status_code == 403
    assert (
        s.patch(f"{url}/{reply['comment_id']}", json={"actor": world["bo"], "status": "resolved"}).status_code
        == 400
    )
    edited = s.patch(
        f"{url}/{root['comment_id']}", json={"actor": world["ada"], "body": "Is this right?"}
    ).json()
    assert edited["body"] == "Is this right?" and edited["edited_at"] and edited["mentions"] == []
    ok(s.delete(f"{url}/{root['comment_id']}", params={"actor": world["ada"]}))
    (c,) = _comments(s, room, art, world["bo"])
    assert c["body"] == "" and c["deleted_at"] and len(c["replies"]) == 2
    lone = _comment(s, room, art, world["ada"], "Alone").json()["comment_id"]
    ok(s.delete(f"{url}/{lone}", params={"actor": world["ada"]}))
    assert len(_comments(s, room, art, world["ada"])) == 1
    assert s.delete(f"{url}/{lone}", params={"actor": world["ada"]}).status_code == 404


def test_comments_stay_hidden_from_outsiders_late_joiners_and_missing_labels(apps, world):
    s, f = apps["session"], world["f"]
    room = _room(s, world, "ada", "bo")
    art = _make(s, room, world["ada"])["artifact_id"]
    root = _comment(s, room, art, world["ada"], "Before Cy joined", TEXT).json()["comment_id"]
    assert (
        _comments(s, room, art, world["dee"]) == 404
        and _comment(s, room, art, world["dee"], "hello").status_code == 404
    )
    _add_member(s, room, world["cy"], world["ada"])
    assert _comments(s, room, art, world["cy"]) == 404
    _comment(s, room, art, world["bo"], f"@{world['cy']} what do you think?", reply_to=root)
    v2_data = ok(_edit(s, room, art, world["ada"], NOTE + "\nMore.\n"), 201)
    v2 = v2_data["artifact_id"]
    assert (
        v2_data["epoch"] == 1
        and _comments(s, room, v2, world["cy"]) == 404
        and _detail(s, room, v2, world["cy"]).status_code == 404
    )
    assert len(_comments(s, room, v2, world["ada"])) == 1 and len(_comments(s, room, v2, world["bo"])) == 1
    assert not f.sql(
        "select 1 from notification where principal_id = %s and space_id = %s", world["cy"], room
    )

    shared = _room(s, world, "ada", "dee")
    secret = _stored(s, shared, world["ada"], "secret.docx", "docx", [world["label"]])["artifact_id"]
    assert (
        _comments(s, shared, secret, world["ada"]) == [] and _comments(s, shared, secret, world["dee"]) == 404
    )
    assert _comment(s, shared, secret, world["ada"], f"@{world['dee']} please look").status_code == 201
    assert not f.sql(
        "select 1 from notification where principal_id = %s and space_id = %s", world["dee"], shared
    )
