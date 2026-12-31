from __future__ import annotations

import json

from tests.verification.helpers import GOOD


def test_content_that_does_not_match_the_request_can_never_be_approved(v, world):
    room = v.room(world["ada"], mode="required")
    t = v.task(room, world["ada"])
    v.read(t)
    apr = v.s.post(
        "/v1/approvals",
        json={
            "task_id": t,
            "tool": "actions.email_send",
            "args_digest": "sha256:something-else",
            "summary": {"to": [world["ada"]], "subject": "Hi", "body": GOOD},
        },
    ).json()
    v.run("verify-run")
    assert (
        v.gate(apr, world["ada"]).json()["state"] == "failed"
        and v.decide(apr, world["ada"]).status_code == 409
    )


def test_an_approver_who_cannot_read_the_sources_sees_the_score_but_no_passages(v, world):
    room = v.room(world["ada"], world["cy"], mode="required")
    t = v.task(room, world["ada"])
    v.read(t, label=world["label"])
    _, apr = v.email(room, world["ada"], GOOD, task=t)
    v.run("verify-run")
    assert v.gate(apr, world["lex"]).status_code == 404

    comp_stage = json.dumps([{"role": "compliance", "status": "pending"}])
    with v.db.tx() as conn:
        conn.execute(
            "update approval set stages = %s, current_stage = 0 where approval_id = %s",
            (comp_stage, apr["approval_id"]),
        )
        conn.execute("delete from principal_group where principal_id = %s", (world["lex"],))
    mine, officer = v.gate(apr, world["ada"]).json(), v.gate(apr, world["lex"]).json()
    assert mine["claims"][0]["evidence"] and officer["claims"][0]["evidence"] == []
    assert officer["check"]["passed"] == 2 and officer["can_decide"] is True

    ps = v.room(world["ada"], mode="required", kind="personal")
    t_ps = v.task(ps, world["ada"])
    v.read(t_ps, label=world["free"])
    _, apr_ps = v.email(ps, world["ada"], GOOD, task=t_ps)
    v.run("verify-run")
    assert v.gate(apr_ps, world["lex"]).status_code == 404
    v.sql(
        "update approval set stages = %s, current_stage = 0 where approval_id = %s",
        comp_stage,
        apr_ps["approval_id"],
    )
    ps_officer = v.gate(apr_ps, world["lex"]).json()
    assert ps_officer["check"]["passed"] == 2 and ps_officer["claims"][0]["evidence"] == []

    v.sql("update principal set active = false where principal_id = %s", world["ada"])
    try:
        assert v.gate(apr_ps, world["ada"]).status_code == 403
    finally:
        v.sql("update principal set active = true where principal_id = %s", world["ada"])


def test_a_release_to_another_room_is_checked_too(v, world):
    room, wide = v.room(world["ada"], mode="required"), v.room(world["ada"], world["bo"])
    mid = v.answer(room, world["ada"], GOOD)
    rel = v.release(mid, wide, "Net leverage is 4.1x. Cash was $9 million.", "For the wider team")
    decide = lambda: v.s.post(
        f"/v1/releases/{rel['release_id']}/decide", json={"approver": world["lex"], "allow": True}
    )
    assert decide().status_code == 409
    v.run("verify-run")
    v.agent([{"n": 2, "verdict": "not_supported"}])
    assert v.gate(rel, world["bo"], "release").status_code == 404
    assert v.gate(rel, world["ada"], "release").json()["can_decide"] is False
    assert decide().status_code == 409
    url = f"/v1/send-checks/release/{rel['release_id']}/accept"
    assert v.s.post(url, json={"principal_id": world["ada"], "n": 2, "reason": "mine"}).status_code == 403
    assert (
        v.s.post(url, json={"principal_id": world["lex"], "n": 2, "reason": "Public number"}).status_code
        == 200
    )
    assert decide().json()["status"] == "approved"


def test_desk_approval_of_answers_and_files(v, world):
    room = v.room(world["ada"], world["bo"])
    mid = v.answer(room, world["ada"], GOOD)
    post = lambda who, kind, ref, note="": v.s.post(
        "/v1/desk-approvals",
        json={"principal_id": who, "subject_kind": kind, "subject_id": ref, "note": note},
    )
    first = post(world["ada"], "message", mid, "Read the source").json()["approvals"]
    assert [(a["approved_by"], a["note"], a["mine"]) for a in first] == [
        (world["ada"], "Read the source", True)
    ]
    assert (
        len(post(world["ada"], "message", mid).json()["approvals"]) == 1
        and post(world["dee"], "message", mid).status_code == 404
    )
    aid = first[0]["desk_approval_id"]
    assert (
        v.s.post(f"/v1/desk-approvals/{aid}/withdraw", json={"principal_id": world["bo"]}).status_code == 403
    )
    assert (
        v.s.post(f"/v1/desk-approvals/{aid}/withdraw", json={"principal_id": world["ada"]}).status_code == 200
    )
    assert v.state(mid, world["bo"]).json()["approvals"] == []

    from session_svc.files.stored_files import StoredFile, save_artifact

    file = StoredFile(
        uri="file:///tmp/x", name="Model.xlsx", kind="xlsx", size_bytes=1, meta={"raw_sha256": "a"}
    )
    with v.db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        one = save_artifact(conn, file, space=space, saved_by=world["ada"])["artifact_id"]
    assert (
        post(world["ada"], "artifact", one).status_code == 403
        and post(world["bo"], "artifact", one).status_code == 201
    )
    seen = lambda ref, who: v.s.get(
        "/v1/desk-approvals", params={"viewer": who, "subject_kind": "artifact", "subject_id": ref}
    ).json()
    assert len(seen(one, world["ada"])["approvals"]) == 1
    with v.db.tx() as conn:
        parent = conn.execute("select * from artifact where artifact_id = %s", (one,)).fetchone()
        two = save_artifact(conn, file, space=space, saved_by=world["bo"], revises=parent)["artifact_id"]
    assert seen(one, world["ada"])["approvals"] == [] and seen(two, world["ada"])["approvals"] == []
    assert (
        post(world["bo"], "artifact", one).status_code == 403
        and post(world["ada"], "artifact", two).status_code == 403
    )

    with v.db.tx() as conn:
        base_v1 = save_artifact(conn, file, space=space, saved_by=world["ada"], label_ids=[world["free"]])
        parent_row = conn.execute(
            "select * from artifact where artifact_id = %s", (base_v1["artifact_id"],)
        ).fetchone()
        save_artifact(
            conn, file, space=space, saved_by=world["ada"], label_ids=[world["label"]], revises=parent_row
        )
    bo_check = seen(base_v1["artifact_id"], world["bo"])
    assert bo_check["can_approve"] is True and bo_check["why_not"] is None
    bo_sign = post(world["bo"], "artifact", base_v1["artifact_id"])
    assert bo_sign.status_code == 201 and "newer version" not in bo_sign.text.lower()
