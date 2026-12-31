from __future__ import annotations

import threading

from tests.conftest import ok
from tests.documents.reviews.helpers import (
    NOTE,
    TEXT,
    _answer,
    _apply,
    _cancel,
    _claim,
    _claim_review,
    _comment,
    _comments,
    _detail,
    _make,
    _race,
    _review,
    _room,
    _stored,
)


def test_failed_cancelled_and_forbidden_edits_end_clearly(apps, world):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    s = apps["session"]
    room = _room(s, world, "ada", "bo")
    art = _make(s, room, world["ada"])["artifact_id"]
    c1 = _comment(s, room, art, world["ada"], "4.8x", TEXT).json()["comment_id"]
    run_job(db, "launch-outcomes")

    rid = _apply(s, room, art, world["ada"], [c1]).json()["review_id"]
    ok(s.post(f"/v1/tasks/{_claim(s, rid)['task_id']}/result", json={"error": "model exploded: stack trace"}))
    run_job(db, "launch-outcomes")
    end = _review(s, room, rid, world["ada"])
    assert end["status"] == "failed" and "stack trace" not in end["error"]

    rid = _apply(s, room, art, world["ada"], [c1]).json()["review_id"]
    run = _claim(s, rid)
    assert _cancel(s, room, rid, world["bo"]).status_code == 403
    stopped = _cancel(s, room, rid, world["ada"]).json()
    assert (
        stopped["status"] == "cancelled" and stopped["cancelled"] is True and "Stopped" in stopped["outcome"]
    )
    assert (
        s.post(f"/v1/tasks/{run['task_id']}/result", json={"result": {"comments": []}}).json()["ok"] is False
    )

    rid = _apply(s, room, art, world["ada"], [c1]).json()["review_id"]
    _answer(s, rid, [{"comment": 1, "edits": [{"ref": "L3", "old": "4.2x", "new": "AKIAABCDEFGHIJKLMNOP"}]}])
    end = _review(s, room, rid, world["ada"])
    assert end["status"] == "unchanged" and end["changes"][0]["status"] == "refused"


def test_cancel_stops_review_in_ready_applying_and_reports_outcome_when_already_saved(apps, world):
    """Stop cancels reviews in ready and applying states, rejects late worker callbacks, and reports clearly when a save raced ahead."""
    s = apps["session"]
    room = _room(s, world, "ada", "bo")
    art = _stored(s, room, world["ada"], "memo.docx", "docx")["artifact_id"]
    c1 = _comment(
        s, room, art, world["bo"], "Update 4.2x to 4.8x", {"kind": "paragraph", "ref": "p1", "quote": "4.2x"}
    ).json()["comment_id"]
    blocks = [{"ref": "p1", "text": "Leverage was 4.2x"}]
    edits = [{"comment": 1, "edits": [{"ref": "p1", "old": "4.2x", "new": "4.8x"}]}]
    change = {
        "comment_id": c1,
        "status": "applied",
        "place": "Paragraph 1",
        "before": "4.2x",
        "after": "4.8x",
    }
    file_v2 = {"uri": "file:///nowhere/cancel_v2.docx", "name": "memo.docx", "kind": "docx", "size_bytes": 12}

    def assert_stop_twice(rid: str) -> None:
        r1 = _cancel(s, room, rid, world["ada"]).json()
        r2 = _cancel(s, room, rid, world["ada"]).json()
        assert r1["status"] == "cancelled" and r1["cancelled"] is True and "Stopped" in r1["outcome"]
        assert r2["status"] == "cancelled" and r2["cancelled"] is True and r2["outcome"] == "Already stopped."

    rid_run = _apply(s, room, art, world["ada"], [c1], blocks=blocks).json()["review_id"]
    assert _review(s, room, rid_run, world["ada"])["status"] == "running"
    assert_stop_twice(rid_run)
    assert _comments(s, room, art, world["ada"])[0]["status"] == "open"

    rid_ready = _apply(s, room, art, world["ada"], [c1], blocks=blocks).json()["review_id"]
    _answer(s, rid_ready, edits)
    assert _review(s, room, rid_ready, world["ada"])["status"] == "ready"
    assert_stop_twice(rid_ready)
    assert _claim_review(s, rid_ready) == [] and _comments(s, room, art, world["ada"])[0]["status"] == "open"

    rid_apply = _apply(s, room, art, world["ada"], [c1], blocks=blocks).json()["review_id"]
    _answer(s, rid_apply, edits)
    (job,) = _claim_review(s, rid_apply)
    assert _review(s, room, rid_apply, world["ada"])["status"] == "applying"
    assert_stop_twice(rid_apply)
    assert (
        s.post(
            f"/v1/reviews/{rid_apply}/apply-text", json={"attempt": job["attempt"], "content": "x"}
        ).status_code
        == 409
    )
    assert (
        s.post(
            f"/v1/reviews/{rid_apply}/applied",
            json={"attempt": job["attempt"], "changes": [change], "file": file_v2},
        ).status_code
        == 409
    )
    detail = _detail(s, room, art, world["ada"]).json()
    assert (
        len(detail["versions"]) == 1
        and detail["comments"][0]["status"] == "open"
        and detail["comments"][0]["settled_by_artifact_id"] is None
    )

    rid_race = _apply(s, room, art, world["ada"], [c1], blocks=blocks).json()["review_id"]
    _answer(s, rid_race, edits)
    (race_job,) = _claim_review(s, rid_race)
    results: dict[str, tuple[int, dict]] = {}

    def _do_cancel(b: threading.Barrier) -> None:
        b.wait()
        r = _cancel(s, room, rid_race, world["ada"])
        results["cancel"] = (r.status_code, r.json())

    def _do_applied(b: threading.Barrier) -> None:
        b.wait()
        r = s.post(
            f"/v1/reviews/{rid_race}/applied",
            json={"attempt": race_job["attempt"], "changes": [change], "file": file_v2},
        )
        results["applied"] = (r.status_code, r.json())

    _race(_do_cancel, _do_applied)
    cancel_code, cancel_body = results["cancel"]
    applied_code, applied_body = results["applied"]
    assert cancel_code == 200
    after = _detail(s, room, art, world["ada"]).json()
    if cancel_body["cancelled"]:
        assert cancel_body["status"] == "cancelled" and applied_code == 409 and len(after["versions"]) == 1
        assert (
            after["comments"][0]["status"] == "open"
            and after["comments"][0]["settled_by_artifact_id"] is None
        )
    else:
        assert cancel_body["status"] == "done" and "already been saved" in cancel_body["outcome"]
        assert (
            applied_code == 200
            and applied_body["artifact_id"] == cancel_body["new_artifact_id"]
            and len(after["versions"]) == 2
        )
        assert (
            after["comments"][0]["status"] == "resolved"
            and after["comments"][0]["settled_by_artifact_id"] == cancel_body["new_artifact_id"]
        )

    if cancel_body["cancelled"]:
        rid_done = _apply(s, room, art, world["ada"], [c1], blocks=blocks).json()["review_id"]
        _answer(s, rid_done, edits)
        (done_job,) = _claim_review(s, rid_done)
        ok(
            s.post(
                f"/v1/reviews/{rid_done}/applied",
                json={"attempt": done_job["attempt"], "changes": [change], "file": file_v2},
            )
        )
        for _ in range(2):
            late = _cancel(s, room, rid_done, world["ada"]).json()
            assert (
                late["status"] == "done"
                and late["cancelled"] is False
                and "already been saved" in late["outcome"]
                and late["new_version"] == 2
            )

    md_art = _make(s, room, world["ada"], NOTE, "markdown", "race.md")["artifact_id"]
    mc = _comment(s, room, md_art, world["bo"], "Change 4.2x to 4.9x").json()["comment_id"]
    mrid = _apply(s, room, md_art, world["ada"], [mc]).json()["review_id"]
    claimed_launch = _claim(s, mrid)
    inline_cancel: list[dict] = []
    inline_result_codes: list[int] = []

    def _cancel_inline(b: threading.Barrier) -> None:
        b.wait()
        inline_cancel.append(ok(_cancel(s, room, mrid, world["ada"]), 200))

    def _finish_inline(b: threading.Barrier) -> None:
        b.wait()
        r = s.post(
            f"/v1/tasks/{claimed_launch['task_id']}/result",
            json={
                "result": {
                    "comments": [{"comment": 1, "edits": [{"ref": "L3", "old": "4.2x", "new": "4.9x"}]}]
                }
            },
        )
        inline_result_codes.append(r.status_code)

    _race(_cancel_inline, _finish_inline)
    assert inline_result_codes[0] in (200, 409)
    ic = inline_cancel[0]
    md_after = _detail(s, room, md_art, world["ada"]).json()
    if ic["cancelled"]:
        assert ic["status"] == "cancelled" and "Stopped" in ic["outcome"] and len(md_after["versions"]) == 1
        assert (
            md_after["comments"][0]["status"] == "open"
            and md_after["comments"][0]["settled_by_artifact_id"] is None
        )
    else:
        assert (
            ic["status"] == "done"
            and "already been saved" in ic["outcome"]
            and ic["new_version"] == 2
            and len(md_after["versions"]) == 2
        )
        assert (
            md_after["comments"][0]["status"] == "resolved"
            and md_after["comments"][0]["settled_by_artifact_id"] == ic["new_artifact_id"]
        )


def test_office_files_are_claimed_once_and_settled_by_the_edge(apps, world):
    s, f = apps["session"], world["f"]
    room = _room(s, world, "ada", "bo")
    art = _stored(s, room, world["ada"], "memo.docx", "docx")["artifact_id"]
    c1 = _comment(
        s, room, art, world["bo"], "4.8x", {"kind": "paragraph", "ref": "p2", "quote": "4.2x"}
    ).json()["comment_id"]
    assert _apply(s, room, art, world["ada"], [c1]).status_code == 400
    rid = _apply(
        s, room, art, world["ada"], [c1], blocks=[{"ref": "p2", "text": "Leverage was 4.2x"}]
    ).json()["review_id"]
    _answer(s, rid, [{"comment": 1, "edits": [{"ref": "p2", "old": "4.2x", "new": "4.8x"}]}])
    assert _review(s, room, rid, world["ada"])["status"] == "ready"
    (job,) = _claim_review(s, rid)
    assert (
        job["edits"] == [{"comment_id": c1, "ref": "p2", "old": "4.2x", "new": "4.8x"}]
        and job["comments"][0]["body"] == "4.8x"
    )
    assert _claim_review(s, rid) == []
    change = {
        "comment_id": c1,
        "status": "applied",
        "place": "Paragraph 2",
        "before": "4.2x",
        "after": "4.8x",
    }
    file = {"uri": "file:///nowhere/2.docx", "name": "memo.docx", "kind": "docx", "size_bytes": 11}

    f.sql("update artifact_review set lease_until = now() - interval '1 second' where review_id = %s", rid)
    (second,) = _claim_review(s, rid)
    assert (
        s.post(
            f"/v1/reviews/{rid}/applied", json={"attempt": job["attempt"], "changes": [change], "file": file}
        ).status_code
        == 409
    )
    done = s.post(
        f"/v1/reviews/{rid}/applied", json={"attempt": second["attempt"], "changes": [change], "file": file}
    ).json()
    assert done["status"] == "done"
    assert (
        s.post(
            f"/v1/reviews/{rid}/applied",
            json={"attempt": second["attempt"], "changes": [change], "file": file},
        ).status_code
        == 409
    )
    assert _comments(s, room, art, world["ada"])[0]["settled_by_artifact_id"] == done["artifact_id"]
