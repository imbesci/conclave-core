from __future__ import annotations

import json

from tests.conftest import ok
from tests.documents.reviews.helpers import (
    CHART,
    NOTE,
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


def test_chart_edits_go_through_the_chart_checks(apps, world):
    s = apps["session"]
    room = _room(s, world, "ada")
    art = _make(s, room, world["ada"], json.dumps(CHART), "chart", "Leverage")["artifact_id"]
    c = [
        _comment(
            s, room, art, world["ada"], t, {"kind": "chart", "series": "Net leverage", "point": "FY25"}
        ).json()["comment_id"]
        for t in "abc"
    ]
    rid = _apply(s, room, art, world["ada"], c).json()["review_id"]
    _answer(
        s,
        rid,
        [
            {"comment": 1, "edits": [{"ref": "data:1:lev", "old": "3.9", "new": "4.1x"}]},
            {
                "comment": 2,
                "edits": [
                    {
                        "ref": "data:1:lev",
                        "old": "3.9",
                        "action": "insert_after",
                        "new": '{"year": "FY26", "lev": 3.5}',
                    }
                ],
            },
            {"comment": 3, "edits": [{"ref": "data:0:lev", "old": "4.2", "new": "about four"}]},
        ],
    )
    end = _review(s, room, rid, world["ada"])
    assert [c["status"] for c in end["changes"]] == ["applied", "applied", "refused"]
    spec = json.loads(
        _detail(s, room, end["new_artifact_id"], world["ada"]).json()["artifact"]["inline_content"]
    )
    assert [(r["year"], r["lev"]) for r in spec["data"]] == [("FY24", 4.2), ("FY25", 4.1), ("FY26", 3.5)]


def test_chart_and_text_edits_refuse_non_finite_numbers_and_bad_edits():
    from session_svc.documents.text_edits import apply_chart_edits, apply_text_edits

    updated, outcomes = apply_chart_edits(
        json.dumps(CHART),
        [
            {"ref": "data:0:lev", "old": "4.2", "new": "1e500"},
            {"ref": "data:0:lev", "old": "4.2", "new": "NaN"},
            {"ref": "data:0:lev", "old": "4.2", "new": "Infinity"},
            {
                "ref": "data:1:lev",
                "old": "3.9",
                "action": "insert_after",
                "new": '{"year": "FY26", "lev": Infinity}',
            },
            {"ref": "data:1:lev", "old": "3.9", "action": "bogus", "new": "4.0"},
            "not-a-dict",
            {"ref": "data:1:lev", "old": "3.9", "new": "4.5"},
        ],
    )
    assert [o["status"] for o in outcomes] == ["refused"] * 6 + ["applied"] and all(
        o["reason"] for o in outcomes[:6]
    )
    assert [(r["year"], r["lev"]) for r in json.loads(updated)["data"]] == [("FY24", 4.2), ("FY25", 4.5)]

    new_text, text_outcomes = apply_text_edits(
        NOTE,
        [
            "not-a-dict",
            {"ref": "L3", "old": "4.2x", "new": "4.9x", "action": "bogus"},
            {"ref": "L3", "old": "4.2x", "new": "4.8x"},
        ],
        paragraphs=True,
    )
    assert [o["status"] for o in text_outcomes] == [
        "refused",
        "refused",
        "applied",
    ] and "4.8x at close." in new_text


def test_apply_comments_succeeds_for_all_inline_text_and_chart_modes_and_stored_chart(apps, world):
    """Every inline text/chart mode and stored .chart.json completes all the way to v2, while damaged charts/JSON fail with 400."""
    s = apps["session"]
    room = _room(s, world, "ada", "bo")

    for mode, fname, content, ref, old, new, expected in [
        ("markdown", "memo.md", "# Memo\n\nLeverage is 4.2x.\n", "L3", "4.2x", "4.8x", "4.8x"),
        ("text", "notes.txt", "Line one\nLeverage is 4.2x.\n", "L2", "4.2x", "4.8x", "4.8x"),
        (
            "html",
            "page.html",
            "<div><h1>Memo</h1><p>Leverage is 4.2x.</p></div>",
            "L1",
            "4.2x",
            "4.8x",
            "4.8x",
        ),
        (
            "svg",
            "chart.svg",
            '<svg xmlns="http://www.w3.org/2000/svg"><text>4.2x</text></svg>',
            "L1",
            "4.2x",
            "4.8x",
            "4.8x",
        ),
        ("mermaid", "flow.mmd", "flowchart LR\n  A[4.2x] --> B[Done]\n", "L2", "4.2x", "4.8x", "4.8x"),
        ("csv", "data.csv", "metric,value\nleverage,4.2\n", "L2", "4.2", "4.8", "4.8"),
        ("json", "config.json", '{\n  "leverage": 4.2\n}\n', "L2", "4.2", "4.8", "4.8"),
        ("chart", "lev.chart.json", json.dumps(CHART), "data:1:lev", "3.9", "4.4", "4.4"),
    ]:
        art = _make(s, room, world["ada"], content, mode, fname)["artifact_id"]
        cid = _comment(s, room, art, world["bo"], f"Update {mode}").json()["comment_id"]
        rid = ok(_apply(s, room, art, world["ada"], [cid]), 201)["review_id"]
        _answer(s, rid, [{"comment": 1, "edits": [{"ref": ref, "old": old, "new": new}]}])
        done = _review(s, room, rid, world["ada"])
        assert done["status"] == "done" and done["new_version"] == 2, (mode, done)
        detail = _detail(s, room, done["new_artifact_id"], world["ada"]).json()["artifact"]
        assert expected in detail["inline_content"] and detail["render_mode"] == mode

    chart_raw = json.dumps(
        {
            "type": "bar",
            "title": "Revenue by Period",
            "xKey": "q",
            "series": [{"key": "y", "label": "Revenue ($M)"}],
            "data": [{"q": f"Q{i:02d} 2026 Segment Performance", "y": 10 + i} for i in range(60)],
        }
    )
    stored_art = _stored(s, room, world["ada"], "rev.chart.json", "chart")["artifact_id"]
    scid = _comment(s, room, stored_art, world["ada"], "Change Q00 to 99").json()["comment_id"]
    srid = _apply(s, room, stored_art, world["ada"], [scid], content=chart_raw).json()["review_id"]
    _answer(s, srid, [{"comment": 1, "edits": [{"ref": "data:0:y", "old": "10", "new": "99"}]}])
    (job,) = _claim_review(s, srid)
    at = ok(
        s.post(f"/v1/reviews/{srid}/apply-text", json={"attempt": job["attempt"], "content": chart_raw}), 200
    )
    updated_chart = at["content"]
    assert json.loads(updated_chart)["data"][0]["y"] == 99
    pretty = json.dumps(json.loads(updated_chart), indent=2)
    chunks = [
        {"page": 1, "heading": "JSON", "text": pretty[i : i + 2000]} for i in range(0, len(pretty), 2000)
    ]
    assert len(chunks) >= 2
    fin = ok(
        s.post(
            f"/v1/reviews/{srid}/applied",
            json={
                "attempt": job["attempt"],
                "changes": at["changes"],
                "file": {
                    "uri": "file:///nowhere/rev_v2.chart.json",
                    "name": "rev.chart.json",
                    "kind": "chart",
                    "size_bytes": len(updated_chart),
                    "chunks": chunks,
                },
            },
        ),
        200,
    )
    assert fin["status"] == "done"
    v2_id = fin["artifact_id"]
    v2_art = _detail(s, room, v2_id, world["ada"]).json()["artifact"]
    assert v2_art["render_mode"] == "chart" and v2_art["version"] == 2

    open_cid = _comment(s, room, v2_id, world["ada"], "Check damaged").json()["comment_id"]
    for bad in [
        "{not json",
        "[1, 2, 3]",
        json.dumps({"type": "bar", "title": "No series", "xKey": "q", "data": [{"q": "Q1", "y": 10}]}),
        json.dumps(
            {"type": "bar", "xKey": "q", "series": [{"label": "Missing key"}], "data": [{"q": "Q1", "y": 10}]}
        ),
        json.dumps({"type": "bar", "xKey": "q", "series": [{"key": "y", "label": "Y"}], "data": []}),
        json.dumps(
            {"type": "bar", "xKey": "q", "series": [{"key": "y", "label": "Y"}], "data": ["not-a-dict"]}
        ),
        json.dumps({"type": "bar", "series": [{"key": "y", "label": "Y"}], "data": [{"y": 10}]}),
        '{"type": "bar", "xKey": "q", "series": [{"key": "y", "label": "Y"}], "data": [{"q": "Q1", "y": NaN}]}',
    ]:
        resp = _apply(s, room, v2_id, world["ada"], [open_cid], content=bad)
        assert resp.status_code == 400 and resp.json().get("detail"), (bad, resp.status_code, resp.text)

    bad_json_art = _stored(s, room, world["ada"], "broken.json", "json")["artifact_id"]
    jcid = _comment(s, room, bad_json_art, world["ada"], "Fix it").json()["comment_id"]
    jresp = _apply(s, room, bad_json_art, world["ada"], [jcid], content="{broken json")
    assert jresp.status_code == 400 and "JSON" in jresp.json()["detail"]

    srid2 = _apply(s, room, v2_id, world["ada"], [open_cid], content=json.dumps(CHART)).json()["review_id"]
    _answer(s, srid2, [{"comment": 1, "edits": [{"ref": "data:0:lev", "old": "4.2", "new": "4.9"}]}])
    (job2,) = _claim_review(s, srid2)
    bad_at = s.post(
        f"/v1/reviews/{srid2}/apply-text",
        json={"attempt": job2["attempt"], "content": '{"type":"bar","data":[]}'},
    )
    assert bad_at.status_code == 400 and bad_at.json().get("detail")


def test_pdf_comments_go_to_the_document_it_was_made_from(apps, world):
    s = apps["session"]
    room = _room(s, world, "ada", "bo")
    pdf = _stored(s, room, world["ada"], "Q4 memo.pdf", "pdf")["artifact_id"]
    word = _stored(s, room, world["ada"], "Q4 Memo.docx", "docx")["artifact_id"]
    _stored(s, room, world["ada"], "Other.docx", "docx")
    c1 = _comment(s, room, pdf, world["bo"], "4.8x", {"kind": "page", "page": 1, "quote": "4.2x"}).json()[
        "comment_id"
    ]
    assert _apply(s, room, pdf, world["ada"], [c1]).status_code == 400
    assert [
        f["artifact_id"]
        for f in s.get(
            f"/v1/spaces/{room}/artifacts/{pdf}/source-documents", params={"viewer": world["ada"]}
        ).json()
    ] == [word]
    blocks = [{"ref": "p1", "text": "Leverage was 4.2x"}]
    assert _apply(s, room, word, world["ada"], [c1], blocks=blocks).status_code == 409
    assert _apply(s, room, word, world["ada"], [c1], comments_on=pdf, blocks=blocks).status_code == 201


def test_direct_edits_are_checked_and_never_overwrite_unseen_work(apps, world):
    s = apps["session"]
    room = _room(s, world, "ada", "bo")
    art = _make(s, room, world["ada"])["artifact_id"]
    v2 = _edit(s, room, art, world["bo"], NOTE + "\nBo's line.\n", note="Added a line")
    assert v2.status_code == 201 and v2.json()["version"] == 2
    lost = _edit(s, room, art, world["ada"], NOTE + "\nAda's line.\n")
    assert lost.status_code == 409 and lost.json()["detail"]["artifact_id"] == v2.json()["artifact_id"]
    diff = s.post(
        f"/v1/spaces/{room}/artifacts/{v2.json()['artifact_id']}/compare",
        json={"viewer": world["ada"], "content": NOTE + "\nAda's line.\n"},
    ).json()
    assert diff["stats"]["changed"] == 1 and diff["identical"] is False
    assert _edit(s, room, art, world["ada"], NOTE + "\nAda's line.\n", overwrite=True).json()["version"] == 3
    assert _edit(s, room, art, world["ada"], NOTE, overwrite=True).status_code == 400
    assert _edit(s, room, art, world["ada"], "ghp_" + "a" * 30, overwrite=True).status_code == 403
    assert _edit(s, room, art, world["dee"], "x").status_code == 404
    chart = _make(s, room, world["ada"], json.dumps(CHART), "chart", "Leverage")["artifact_id"]
    assert (
        _edit(
            s, room, chart, world["ada"], json.dumps({**CHART, "data": [{"year": "FY24", "lev": "high"}]})
        ).status_code
        == 400
    )
    word = _stored(s, room, world["ada"], "memo.docx", "docx")["artifact_id"]
    assert _edit(s, room, word, world["ada"], "x").status_code == 400
    save = {
        "uploaded_by": world["bo"],
        "uri": "file:///nowhere/3.docx",
        "size_bytes": 3,
        "only_if_latest": True,
    }
    assert s.post(f"/v1/spaces/{room}/artifacts/{word}/versions", json=save).status_code == 201
    assert (
        s.post(f"/v1/spaces/{room}/artifacts/{word}/versions", json=save).json()["detail"]["error"]
        == "newer_version"
    )
