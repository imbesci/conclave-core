from __future__ import annotations

import json

from tests.conftest import ok
from tests.verification.helpers import GOOD


def test_reporting_a_wrong_citation(v, world):
    room = v.room(world["ada"], world["cy"])
    mid = v.answer(room, world["ada"], GOOD)
    v.check(mid, world["ada"])
    post = lambda who, **kw: v.s.post(
        "/v1/citation-reports",
        json={"principal_id": who, "message_id": mid, "reason": "That is gross leverage", **kw},
    )
    out = post(world["cy"], claim_n=1).json()["reports"]
    assert (out[0]["claim_n"], out[0]["object_ref"], out[0]["reported_by"]) == (
        1,
        "doc-review#0",
        world["cy"],
    )
    ref = {"server": "docs", "object_ref": "doc-review#0", "quote": "4.1x"}
    assert len(post(world["ada"], evidence=ref).json()["reports"]) == 2
    assert (
        post(world["dee"], claim_n=1).status_code == 404 and post(world["ada"], claim_n=99).status_code == 404
    )
    assert (
        post(world["ada"]).status_code == 422
        and post(world["ada"], evidence=ref, reason="bad\x00reason").status_code == 400
    )
    told = v.sql(
        "select principal_id from notification where kind = 'citation.reported' and space_id = %s", room
    )
    assert [r["principal_id"] for r in told] == [world["ada"]]


def test_citation_report_keeps_check_labels_and_never_launders_restricted_evidence(v, world):
    room = v.room(world["ada"], world["bo"])
    mid = v.answer(room, world["bo"], "Revenue was $100M.", label=world["free"])
    secret_quote = "CONFIDENTIAL_DEAL_EBITDA_99M"
    with v.db.tx() as conn:
        chk_id = f"chk_cr_{world['tag']}"
        conn.execute(
            """insert into content_check
                 (check_id, subject_kind, subject_id, space_id, epoch, label_ids, content_sha256, status, claims_total, claims_passed, current)
               values (%s, 'message', %s, %s, 1, %s, %s, 'done', 1, 0, true)""",
            (chk_id, mid, room, [world["label"]], "sha256:cr"),
        )
        conn.execute(
            """insert into content_claim
                 (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
               values (%s, 1, 0, 10, 'figure', 'Revenue was $100M', '', 'unsupported', 'rule', %s, '[]', 'diff')""",
            (chk_id, json.dumps([{"server": "store1", "object_ref": "secret_rec_1", "quote": secret_quote}])),
        )
    assert v.state(mid, world["bo"]).json()["status"] == "none"

    rpt = ok(
        v.s.post(
            "/v1/citation-reports",
            json={
                "principal_id": world["ada"],
                "message_id": mid,
                "claim_n": 1,
                "reason": "Wrong restricted source",
            },
        ),
        201,
    )
    assert len(rpt["reports"]) == 1

    bo_after = v.state(mid, world["bo"]).json()
    assert secret_quote not in json.dumps(bo_after) and bo_after["reports"] == []
    assert (
        world["label"]
        in v.sql("select label_ids from citation_report where message_id = %s", mid)[0]["label_ids"]
    )
    assert (
        v.sql(
            "select * from notification where principal_id = %s and kind = 'citation.reported' and space_id = %s",
            world["bo"],
            room,
        )
        == []
    )
    v.sql("update citation_report set label_ids = '{}' where message_id = %s", mid)
    assert v.state(mid, world["bo"]).json()["reports"] == []


def test_workbook_findings_belong_to_one_version(v, world):
    from session_svc.files.stored_files import StoredFile, save_artifact

    room = v.room(world["ada"], world["bo"])
    with v.db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        art = save_artifact(
            conn,
            StoredFile(uri="file:///tmp/x", name="Model.xlsx", kind="xlsx", size_bytes=1),
            space=space,
            saved_by=world["ada"],
            label_ids=[world["label"]],
        )["artifact_id"]
    url = f"/v1/artifacts/{art}/workbook-check"
    assert v.s.get(url, params={"viewer": world["ada"]}).json()["status"] == "none"
    finding = {
        "kind": "typed_over",
        "severity": "high",
        "sheet": "P&L",
        "cell": "C14",
        "message": "C14 is a typed number",
    }
    body = {
        "principal_id": world["ada"],
        "findings": [finding],
        "formulas": 12,
        "sheets": 2,
        "content_sha256": "sha256:abc",
    }
    assert v.s.post(url, json=body).json()["findings"] == [finding]
    again = v.s.post(url, json={**body, "findings": []}).json()
    assert (again["status"], again["findings"], again["formulas"]) == ("done", [], 12)
    assert v.s.get(url, params={"viewer": world["bo"]}).status_code == 404
    assert v.s.post(url, json={**body, "principal_id": world["dee"]}).status_code == 404
