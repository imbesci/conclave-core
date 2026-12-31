from __future__ import annotations

import json

from tests.conftest import ok
from tests.verification.helpers import GOOD


def test_model_quality_shows_totals_for_groups_large_enough_only(v, world):
    model = f"lab/model-{world['tag']}"
    usage = {
        "total_tokens": 1000,
        "latency_ms": 2000,
        "models": {model: {"total_tokens": 900}, "lab/other": {"total_tokens": 100}},
    }
    room = v.room(world["ada"], world["cy"], world["dee"], mode="on")
    for who in ("ada", "cy", "ada", "cy"):
        last = v.answer(room, world[who], GOOD, usage=usage)
    get = lambda who, days=30: v.s.get("/v1/model-quality", params={"viewer": who, "days": days})
    mine = lambda: [r for r in get(world["pat"]).json()["rows"] if r["model"] == model]
    assert mine() == []
    v.answer(room, world["ada"], GOOD, usage=usage)
    assert mine() == []
    v.answer(room, world["dee"], GOOD, usage=usage)
    v.run("verify-new-answers", *["verify-run"] * 3)
    v.s.post(
        "/v1/desk-approvals",
        json={"principal_id": world["cy"], "subject_kind": "message", "subject_id": last},
    )
    v.s.post(
        "/v1/citation-reports",
        json={"principal_id": world["cy"], "message_id": last, "claim_n": 1, "reason": "wrong one"},
    )
    (row,) = mine()
    assert row["role"] == "lead" and (
        row["answers"],
        row["checked"],
        row["claims"],
        row["claims_supported"],
    ) == (6, 6, 12, 12)
    assert (row["claims_by_agent"], row["bad_citations"], row["desk_approved"]) == (0, 1, 1)
    assert (row["avg_tokens"], row["avg_ms"], row["small_sample"]) == (1000, 2000, True)
    assert (
        get(world["ada"]).status_code == 403
        and get(world["lex"]).status_code == 403
        and get(world["pat"], 29).status_code == 400
    )


def test_share_blocks_verified_answer_whose_check_rests_on_sources_target_room_cannot_read(v, world):
    """Leftover 1: In a required-check room, sharing an unlabelled answer whose passing check relies on
    restricted sources unreadable by the target room must be blocked by send_gate.message_egress_block."""
    src_room = v.room(world["ada"], mode="required")
    target_room = v.room(world["ada"], world["bo"], mode="off")
    peer_room = v.room(world["ada"], mode="off")

    mid = v.answer(src_room, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(mid, world["ada"]).json()["status"] == "done"
    v.taint_check(mid, world["label"], read_log=True)

    blocked = v.share(mid, target_room)
    assert blocked.status_code == 409, blocked.text
    assert (
        blocked.json()["detail"]["error"] == "check_required"
        and "target room" in blocked.json()["detail"]["reason"].lower()
    )
    assert v.share(mid, peer_room).status_code == 200


def test_provenance_follows_multi_hop_shares_forks_redirects_and_old_copies(v, world):
    """Finding 5: verification rules and check source labels follow answers across any mix of hops
    (share -> share, share -> fork -> share, off -> required -> off, personal redirects, and old unmarked copies)."""
    src_room = v.room(world["ada"], mode="required")
    personal = v.f.space(world["ada"], name="Ada Personal", kind="personal")
    peer_room = v.room(world["ada"], mode="off")
    target_room = v.room(world["ada"], world["bo"], mode="off")

    mid = v.answer(src_room, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(mid, world["ada"]).json()["status"] == "done"
    v.taint_check(mid, world["label"], read_log=True)

    assert v.share(mid, target_room).status_code == 409
    hop1_id = ok(v.share(mid, personal), 200)["message_id"]

    hop2_blocked = v.share(hop1_id, target_room)
    assert hop2_blocked.status_code == 409 and hop2_blocked.json()["detail"]["error"] == "check_required"

    hop2_peer_id = ok(v.share(hop1_id, peer_room), 200)["message_id"]
    hop3_blocked = v.share(hop2_peer_id, target_room)
    assert hop3_blocked.status_code == 409 and hop3_blocked.json()["detail"]["error"] == "check_required"

    forked_personal = v.fork(personal, hop1_id, "Forked Personal")
    forked_copy = v.agent_msgs(forked_personal)[0]
    assert (
        world["label"] in forked_copy["label_ids"]
        and forked_copy["body"].get("verification_required") is True
    )
    assert v.share(forked_copy["message_id"], target_room).status_code == 409

    rel = v.release(hop1_id, target_room, "Net leverage is 4.1x.", "Release from shared copy")
    rchk = v.sql(
        "select label_ids, required from content_check where subject_kind = 'release' and subject_id = %s and current",
        rel["release_id"],
    )[0]
    assert rchk["required"] is True and world["label"] in rchk["label_ids"]

    on_mid = v.answer(v.room(world["ada"], mode="on"), world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    v.taint_check(on_mid, world["label"])
    on_hop1_id = ok(v.share(on_mid, personal), 200)["message_id"]
    assert v.share(on_hop1_id, target_room).status_code == 409

    off_origin, req_mid_room = v.room(world["ada"], mode="off"), v.room(world["ada"], mode="required")
    orig_unverified = v.answer(off_origin, world["ada"], GOOD)
    s_req_id = ok(v.share(orig_unverified, req_mid_room), 200)["message_id"]
    fork_from_req = v.fork(req_mid_room, s_req_id, "Req Fork")
    ok(v.set_mode(fork_from_req, world["ada"], "off"))
    fork_req_msg = v.agent_msgs(fork_from_req)[0]
    assert v.share(fork_req_msg["message_id"], target_room).status_code == 409
    v.check(orig_unverified, world["ada"])
    assert v.share(fork_req_msg["message_id"], target_room).status_code == 200

    unchecked_in_req = v.answer(src_room, world["ada"], "Northwind leverage is 9.9x.")
    old_redirect_id, old_fork_id = f"msg_oldred_{world['tag']}", f"msg_oldfrk_{world['tag']}"
    with v.db.tx() as conn:
        src_row = conn.execute("select * from message where message_id = %s", (unchecked_in_req,)).fetchone()
        conn.execute(
            "insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id) values (%s, %s, 1, %s, 'agent', %s, '{}', %s)",
            (
                old_redirect_id,
                personal,
                src_row["author"],
                json.dumps({"text": "Northwind leverage is 9.9x."}),
                src_row["task_id"],
            ),
        )
        conn.execute(
            "insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id) values (%s, %s, 1, %s, 'agent', %s, '{}', null)",
            (
                old_fork_id,
                peer_room,
                src_row["author"],
                json.dumps(
                    {"text": "Northwind leverage is 9.9x.", "forked_from_message_id": old_redirect_id}
                ),
            ),
        )
    assert (
        v.share(old_redirect_id, target_room).status_code == 409
        and v.share(old_fork_id, target_room).status_code == 409
    )

    v.run("verify-run")
    rel_msg_id = ok(
        v.s.post(f"/v1/releases/{rel['release_id']}/decide", json={"approver": world["lex"], "allow": True}),
        200,
    )["released_message_id"]
    from session_svc.verification.send_gate.provenance import message_egress_block

    with v.db.tx() as conn:
        rel_msg = conn.execute("select * from message where message_id = %s", (rel_msg_id,)).fetchone()
        assert message_egress_block(conn, rel_msg) is None
        pseudo_copy = {
            **rel_msg,
            "message_id": f"msg_relcopy_{world['tag']}",
            "body": {"text": "Net leverage is 4.1x.", "release_id": rel["release_id"]},
        }
        assert message_egress_block(conn, pseudo_copy, target_space_id=target_room) is not None

    shared_room = v.room(world["ada"], world["bo"], mode="on")
    sec_in_shared = v.answer(shared_room, world["ada"], GOOD, label=world["free"])
    v.run("verify-new-answers", "verify-run")
    v.taint_check(sec_in_shared, world["label"])
    bo_fork = v.fork(shared_room, sec_in_shared, "Bo Fork", actor=world["bo"])
    assert v.agent_msgs(bo_fork, world["bo"]) == []
