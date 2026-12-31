from __future__ import annotations

from tests.conftest import ok
from tests.verification.helpers import CALC, GOOD, MIXED


def test_an_email_waits_for_its_check_and_each_failing_claim_needs_a_reason(v, world):
    room = v.room(world["ada"], world["bo"], mode="required")
    task, apr = v.email(room, world["ada"], MIXED + " Cash was $9 million.")
    early = v.decide(apr, world["ada"])
    assert early.status_code == 409 and "being checked" in early.json()["detail"]["reason"]
    v.run("verify-run")
    assert (
        v.gate(apr, world["ada"]).json()["state"] == "waiting"
        and v.decide(apr, world["ada"]).status_code == 409
    )
    v.agent([{**CALC, "n": 2}, {"n": 3, "verdict": "not_supported", "reason": "No source gives cash."}])
    view = v.gate(apr, world["ada"]).json()
    assert (view["state"], view["can_decide"], view["check"]["passed"], view["check"]["total"]) == (
        "needs_look",
        True,
        2,
        3,
    )
    blocked = v.decide(apr, world["ada"])
    assert blocked.status_code == 409 and "1 claim isn't backed" in blocked.json()["detail"]["reason"]

    accept = lambda who, n, reason: v.s.post(
        f"/v1/send-checks/approval/{apr['approval_id']}/accept",
        json={"principal_id": who, "n": n, "reason": reason},
    )
    assert accept(world["bo"], 3, "looks fine").status_code == 404
    assert accept(world["ada"], 1, "looks fine").status_code == 409
    assert accept(world["ada"], 3, "   ").status_code == 422
    acc = accept(world["ada"], 3, "Confirmed with the CFO by phone").json()
    assert (
        acc["state"] == "passed" and acc["claims"][2]["accepted_reason"] == "Confirmed with the CFO by phone"
    )
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"
    audited = v.sql(
        "select record from audit_event where stream = 'content_claim' and record ->> 'accepted_at' is not null order by seq desc limit 1"
    )[0]["record"]
    assert (audited["accepted_by"], audited["accepted_reason"]) == (
        world["ada"],
        "Confirmed with the CFO by phone",
    )

    ask = lambda digest: v.s.get(
        f"/v1/approvals/{apr['approval_id']}/send-check", params={"args_digest": digest}
    ).json()["allowed"]
    assert ask(apr["args_digest"]) and not ask("sha256:other")
    _, changed = v.email(room, world["ada"], "Net leverage is 4.9x.", task=task)
    assert changed["approval_id"] != apr["approval_id"] and v.decide(changed, world["ada"]).status_code == 409
    assert v.decide(changed, world["ada"], allow=False).json()["status"] == "declined"


def test_an_email_with_nothing_wrong_passes_and_rooms_without_the_rule_are_unchanged(v, world):
    _, free = v.email(v.room(world["ada"]), world["ada"], "Net leverage is 9.9x.")
    assert (
        v.gate(free, world["ada"]).json()["required"] is False
        and v.decide(free, world["ada"]).json()["status"] == "approved"
    )
    _, apr = v.email(v.room(world["ada"], mode="required"), world["ada"], GOOD)
    v.run("verify-run")
    assert (
        v.gate(apr, world["ada"]).json()["state"] == "passed"
        and v.decide(apr, world["ada"]).json()["status"] == "approved"
    )


def test_fenced_and_unclosed_code_blocks_cannot_bypass_email_verification_gate(v, world):
    room = v.room(world["ada"], world["bo"], mode="required")
    aprs = []
    for body in (
        "Summary table:\n```\nNorthwind leverage is 9.9x and EBITDA is $999M.\n```\n",
        "Summary:\n~~~\nNorthwind leverage is 9.9x and EBITDA is $999M.\n",
    ):
        _, a = v.email(room, world["ada"], body)
        v.run("verify-run")
        assert (
            v.decide(a, world["ada"]).status_code == 409
            and len(v.gate(a, world["ada"]).json()["claims"]) >= 1
        )
        aprs.append(a)

    apr = aprs[0]
    with v.db.tx() as conn:
        conn.execute(
            "update content_check set status = 'done', claims_total = 0, claims_passed = 0 where subject_kind = 'approval' and subject_id = %s and current",
            (apr["approval_id"],),
        )
        conn.execute(
            "delete from content_claim where check_id in (select check_id from content_check where subject_kind = 'approval' and subject_id = %s and current)",
            (apr["approval_id"],),
        )
    assert v.decide(apr, world["ada"]).status_code == 409
    v.drain_launches()


def test_the_rule_covers_what_was_already_waiting_or_approved_and_turning_it_off_frees_nothing(v, world):
    room = v.room(world["ada"])
    _, waiting = v.email(room, world["ada"], "Net leverage is 4.9x.")
    done_task, done = v.email(room, world["ada"], "Leverage is 5.9x.")
    assert v.decide(done, world["ada"]).json()["status"] == "approved"
    ok(v.set_mode(room, world["ada"], "required"))
    assert v.decide(waiting, world["ada"]).status_code == 409
    v.run("verify-pending-sends")
    assert v.gate(waiting, world["ada"]).json()["check"]["status"] == "queued"
    _, again = v.email(room, world["ada"], "Leverage is 5.9x.", task=done_task)
    assert (again["approval_id"], again["status"]) == (done["approval_id"], "pending")

    ok(v.set_mode(room, world["ada"], "off"))
    assert v.decide(waiting, world["ada"]).status_code == 409
    v.run("verify-run")
    v.drain_launches()


def test_send_check_blocks_when_verification_becomes_required_after_approval(v, world):
    room = v.room(world["ada"], world["bo"])
    _, apr = v.email(room, world["ada"], "Northwind leverage is 9.9x.")
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"
    check_send = lambda: v.s.get(
        f"/v1/approvals/{apr['approval_id']}/send-check", params={"args_digest": apr["args_digest"]}
    ).json()["allowed"]
    assert check_send() is True
    ok(v.set_mode(room, world["ada"], "required"))
    assert check_send() is False


def test_fork_space_cannot_bypass_required_verification_for_sharing_or_release(v, world):
    room_a, room_b = v.room(world["ada"], mode="required"), v.room(world["ada"], world["bo"])
    msg_a = v.answer(room_a, world["ada"], "Northwind leverage is 9.9x.")
    assert v.share(msg_a, room_b).status_code == 409

    fork1 = v.fork(room_a, msg_a, "Fork 1")
    assert (
        v.s.get(f"/v1/spaces/{fork1}/verification-setting", params={"viewer": world["ada"]}).json()["mode"]
        == "required"
    )
    fork1_msg = v.agent_msgs(fork1)[0]
    assert v.share(fork1_msg["message_id"], room_b).status_code == 409

    ok(v.set_mode(fork1, world["ada"], "off"))
    assert v.share(fork1_msg["message_id"], room_b).status_code == 409
    fork2 = v.fork(fork1, fork1_msg["message_id"], "Fork 2")
    assert v.share(v.agent_msgs(fork2)[0]["message_id"], room_b).status_code == 409
    rel = v.release(fork1_msg["message_id"], room_b, "Northwind leverage is 9.9x.", "Try release from fork")
    assert (
        v.s.post(
            f"/v1/releases/{rel['release_id']}/decide", json={"approver": world["lex"], "allow": True}
        ).status_code
        == 409
    )

    good_a = v.answer(room_a, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(good_a, world["ada"]).json()["passed"] == 2
    fork_ok = v.fork(room_a, good_a, "Verified Fork")
    fork_ok_msg = next(m for m in v.agent_msgs(fork_ok) if m["body"].get("text") == GOOD)
    assert v.share(fork_ok_msg["message_id"], room_b).status_code == 200
    v.drain_launches()


def test_email_checker_cannot_confirm_claims_using_sources_unreadable_by_recipients(v, world):
    room = v.room(world["ada"], mode="required")
    t = v.task(room, world["ada"])
    _, apr = v.email(
        room, world["ada"], "Project Falcon EBITDA is $344M.", task=t, to=[world["bo"]], subject="Update"
    )
    v.run("verify-run")
    launched = v.claim()
    chk_id = v.sql(
        "select check_id from content_check where subject_kind = 'approval' and subject_id = %s and current",
        apr["approval_id"],
    )[0]["check_id"]
    checker = next(
        c for c in launched if v.s.get(f"/v1/tasks/{c['task_id']}").json()["purpose_ref"] == chk_id
    )
    v.read(
        checker["task_id"], text="Project Falcon EBITDA is $344M.", ref="deal-falcon#0", label=world["label"]
    )
    ok(
        v.s.post(
            f"/v1/tasks/{checker['task_id']}/result",
            json={
                "result": {
                    "claims": [
                        {
                            "n": 1,
                            "verdict": "supported",
                            "reason": "Found in deal doc.",
                            "sources": [
                                {
                                    "server": "docs",
                                    "object_ref": "deal-falcon#0",
                                    "quote": "Project Falcon EBITDA is $344M.",
                                }
                            ],
                        }
                    ]
                }
            },
        )
    )
    v.run("launch-outcomes")
    gate = v.gate(apr, world["ada"]).json()
    assert gate["state"] != "passed" and gate["claims"][0]["verdict"] == "unsupported"
    assert v.decide(apr, world["ada"]).status_code == 409

    t2 = v.task(room, world["ada"])
    v.read(t2, text="Project Falcon EBITDA is $344M.", ref="deal-falcon#1", label=world["label"])
    _, apr2 = v.email(
        room, world["ada"], "Project Falcon EBITDA is $344M.", task=t2, to=[world["cy"]], subject="Update"
    )
    v.run("verify-run")
    assert v.gate(apr2, world["ada"]).json()["state"] == "passed"
    v.sql("delete from principal_group where principal_id = %s", world["cy"])
    try:
        assert (
            v.gate(apr2, world["ada"]).json()["state"] != "passed"
            and v.decide(apr2, world["ada"]).status_code == 409
        )
    finally:
        v.sql(
            "insert into principal_group (principal_id, group_id) values (%s, %s) on conflict do nothing",
            world["cy"],
            f"g_{world['tag']}",
        )


def test_when_checking_cannot_run_the_email_stays_blocked_and_says_why(v, world):
    _, apr = v.email(v.room(world["ada"], mode="required"), world["ada"], MIXED)
    v.run("verify-run")
    (c,) = v.claim()
    ok(v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "no model"}))
    v.run("launch-outcomes")
    view = v.gate(apr, world["ada"]).json()
    assert (view["state"], view["message"]) == ("failed", "The check stopped before it finished. Try again.")
    assert v.decide(apr, world["ada"]).status_code == 409
    assert (
        v.s.post(
            f"/v1/send-checks/approval/{apr['approval_id']}/accept",
            json={"principal_id": world["ada"], "n": 2, "reason": "fine"},
        ).status_code
        == 409
    )
    ok(v.s.post(f"/v1/send-checks/approval/{apr['approval_id']}/retry", json={"principal_id": world["ada"]}))
    v.run("verify-run")
    v.agent([CALC])
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"


def test_an_agent_that_never_starts_fails_the_check_in_the_end(v, world):
    mid = v.answer(v.room(world["ada"]), world["ada"], MIXED)
    v.check(mid, world["ada"])
    v.sql("update content_check set created_at = now() - interval '1 hour' where subject_id = %s", mid)
    assert v.tend(mid) is None
    assert "too long" in v.state(mid, world["ada"]).json()["error"] and v.claim() == []
