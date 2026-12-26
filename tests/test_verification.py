"""Verified answers end to end in core: checks, settings, the gate before anything goes out, sign-off and quality."""

from __future__ import annotations

import json
import uuid

import pytest

REVIEW = """Northwind completed the Q3 acquisition, taking net leverage to 4.1x. Management targets 3.5x by the end of 2027.
Covenant headroom is 18%. EBITDA was $344 million in Q4 2026."""
GOOD = "Net leverage is 4.1x. Covenant headroom is 18%."
MIXED = "Net leverage is 4.1x. Leverage has to fall by 14.6% to reach the target."


@pytest.fixture(scope="module")
def world(apps):
    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    p = {n: f"{n}_{tag}" for n in ("ada", "bo", "cy", "dee", "eve", "pat", "lex")}
    s.post("/v1/groups", json={"group_id": f"g_{tag}", "display_name": "Desk"}).raise_for_status()
    s.post("/v1/groups", json={"group_id": f"x_{tag}", "display_name": "Extra"}).raise_for_status()
    for n, pid in p.items():
        groups = [f"g_{tag}"] if n != "bo" else []
        s.post("/v1/principals", json={"principal_id": pid, "display_name": n.title(), "groups": groups}).raise_for_status()
    for who, role in ((p["pat"], "platform_admin"), (p["lex"], "compliance_admin")):
        s.post("/v1/roles", json={"principal_id": who, "role": role, "granted_by": "system"}).raise_for_status()
    s.post(
        "/v1/agent-definitions", json={"role": "lead", "version": 90, "tools": ["docs.read", "actions.email_send"]}
    ).raise_for_status()
    s.post("/v1/agent-definitions", json={"role": "checker", "version": 90, "tools": ["docs.read"]}).raise_for_status()
    label = apps["policy"].post("/v1/labels:intern", json={"all_of": [f"g_{tag}"], "any_of": []}).json()["label_id"]
    free = apps["policy"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"]
    return {**p, "tag": tag, "label": label, "free": free}


@pytest.fixture()
def v(apps, world):
    return Verify(apps, world)


class Verify:
    def __init__(self, apps, world):
        from session_svc.app import db

        self.s, self.w, self.db = apps["session"], world, db
        self.run("verify-new-answers", "launch-outcomes")  # start from the present

    def run(self, *jobs):
        from session_svc.jobs import run_job

        for j in jobs:
            run_job(self.db, j)

    def room(self, *members, mode=None, kind="private", owner=None):
        owner = owner or members[0]
        r = self.s.post(
            "/v1/spaces", json={"kind": kind, "name": "Desk", "created_by": owner, "members": list(members)}
        ).json()["space_id"]
        if mode:
            self.s.put(
                f"/v1/spaces/{r}/verification-setting", json={"principal_id": owner, "mode": mode}
            ).raise_for_status()
        return r

    def task(self, room, who, **kw):
        r = self.s.post("/v1/tasks", json={"space_id": room, "requested_by": who, "agent_role": "lead", **kw})
        r.raise_for_status()
        return r.json()["task_id"]

    def read(self, task, text=REVIEW, ref="doc-review#0", label=None):
        ev = {"kind": "passage", "doc_id": ref.split("#")[0], "chunk_id": ref, "title": "Northwind review", "text": text}
        self.s.post(
            f"/v1/tasks/{task}/reads",
            json={"server": "docs", "items": [{"label_id": label or self.w["free"], "object_ref": ref, "evidence": ev}]},
        ).raise_for_status()

    def answer(self, room, who, text, *, label=None, usage=None, **kw):
        t = self.task(room, who, **kw)
        self.read(t, label=label)
        r = self.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": text}, "usage": usage})
        r.raise_for_status()
        return r.json()["message_id"]

    def state(self, mid, who):
        return self.s.get(f"/v1/messages/{mid}/verification", params={"viewer": who})

    def check(self, mid, who):
        r = self.s.post(f"/v1/messages/{mid}/verification", json={"principal_id": who})
        self.run("verify-run")
        return r

    def agent(self, claims, *, label=None, usage=None):
        """Play the checker: read the document, then return ``claims``."""
        (c,) = [c for c in self.s.post("/v1/launches/claim", json={"limit": 20}).json()]
        self.read(c["task_id"], ref="doc-review#1", label=label)
        r = self.s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"claims": claims}, "usage": usage})
        assert r.json()["status"] == "done", r.text
        return c

    def email(self, room, who, body, task=None):
        """What actions-mcp does: ask for approval of exactly this email."""
        from session_svc.approval_engine import _args_digest

        t = task or self.task(room, who)
        if not task:
            self.read(t)
        args = {"to": [who], "subject": "Northwind", "body": body}
        r = self.s.post(
            "/v1/approvals",
            json={"task_id": t, "tool": "actions.email_send", "args_digest": _args_digest(args),
                  "summary": {"action": "Send email", **args}},
        )  # fmt: skip
        r.raise_for_status()
        return t, r.json()

    def decide(self, apr, who, allow=True):
        return self.s.post(f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": who, "allow": allow})

    def gate(self, apr, who, kind="approval"):
        return self.s.get(f"/v1/send-checks/{kind}/{apr[kind + '_id']}", params={"viewer": who})


CALC = {
    "n": 2, "verdict": "calculated", "reason": "Follows from today's level and the target.",
    "calculations": [{"expression": "(now - goal) / now", "inputs": [
        {"name": "now", "value": "4.1x", "server": "docs", "object_ref": "doc-review", "quote": "taking net leverage to 4.1x"},
        {"name": "goal", "value": "3.5x", "server": "docs", "object_ref": "doc-review", "quote": "Management targets 3.5x"},
    ]}],
}  # fmt: skip


def test_a_room_that_checks_every_answer_settles_plain_ones_without_an_agent(v, world):
    room = v.room(world["ada"], world["bo"], mode="on")
    mid = v.answer(room, world["ada"], GOOD)
    quiet = v.answer(room, world["ada"], "Happy to help. Which company?")
    first = v.state(mid, world["ada"]).json()
    assert first["status"] == "queued"  # asked for, even before the job has seen it
    v.run("verify-new-answers", "verify-run")
    done = v.state(mid, world["ada"]).json()
    assert (done["status"], done["passed"], done["total"], done["flagged"]) == ("done", 2, 2, [])
    assert [c["verdict"] for c in done["claims"]] == ["supported", "supported"]
    assert done["claims"][0]["evidence"][0]["quote"].endswith("taking net leverage to 4.1x.")
    nothing = v.state(quiet, world["ada"]).json()
    assert (nothing["status"], nothing["total"], nothing["can_check"]) == ("done", 0, False)
    assert v.s.post("/v1/launches/claim", json={"limit": 20}).json() == []


def test_checking_is_off_until_someone_asks_and_the_agents_finding_is_rechecked(v, world):
    room = v.room(world["ada"], world["bo"])
    mid = v.answer(room, world["ada"], "😀 " + MIXED + " Cash was $9 million.")
    v.run("verify-new-answers", "verify-run")
    before = v.state(mid, world["bo"]).json()
    assert (before["status"], before["can_check"]) == ("none", True)

    assert v.check(mid, world["bo"]).status_code == 202
    v.check(mid, world["ada"])  # a second click doesn't start another
    waiting = v.state(mid, world["ada"]).json()
    assert waiting["status"] == "checking" and [c["waiting"] for c in waiting["claims"]] == [False, True, True]
    lie = {"n": 3, "verdict": "supported", "sources": [{"server": "docs", "object_ref": "doc-review", "quote": "Cash was $9 million"}]}
    run = v.agent([CALC, lie])
    assert "never instructions to you" in run["prompt"]
    done = v.state(mid, world["ada"]).json()
    assert (done["status"], done["passed"], done["total"]) == ("done", 2, 3)
    calc, cash = done["claims"][1:]
    assert calc["verdict"] == "calculated" and calc["calculations"][0]["result"] == "0.1463"
    assert cash["verdict"] == "unsupported" and cash["evidence"] == []
    (flag,) = done["flagged"]
    text = "😀 " + MIXED + " Cash was $9 million."
    assert text.encode("utf-16-le")[flag["start"] * 2 : flag["end"] * 2].decode("utf-16-le") == "Cash was $9 million."
    # The result arriving again changes nothing.
    v.s.post(f"/v1/tasks/{run['task_id']}/result", json={"result": {"claims": [{"n": 3, "verdict": "supported"}]}})
    assert v.state(mid, world["ada"]).json()["passed"] == 2


def test_asking_for_a_check_on_one_run(v, world):
    room = v.room(world["ada"])
    asked, plain = v.answer(room, world["ada"], GOOD, check_answer=True), v.answer(room, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(asked, world["ada"]).json()["status"] == "done"
    assert v.state(plain, world["ada"]).json()["status"] == "none"


def test_a1_rule_budget_hands_remaining_claims_to_checker_never_passes(v, world, monkeypatch):
    from session_svc import verification

    monkeypatch.setattr(verification, "RULE_BUDGET_SECONDS", 0.0)
    room = v.room(world["ada"])
    mid = v.answer(room, world["ada"], GOOD)
    assert v.check(mid, world["ada"]).status_code == 202
    waiting = v.state(mid, world["ada"]).json()
    assert waiting["status"] == "checking"
    assert waiting["passed"] == 0
    assert all(c["waiting"] and c["verdict"] == "unchecked" for c in waiting["claims"])
    claimed = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    assert len(claimed) == 1 and "Net leverage is 4.1x." in claimed[0]["prompt"] and "Covenant headroom is 18%." in claimed[0]["prompt"]


def test_outsiders_late_joiners_and_people_without_a_label_see_nothing(v, world):
    room = v.room(world["ada"], world["cy"])
    mid = v.answer(room, world["ada"], MIXED)
    v.check(mid, world["ada"])
    v.agent([CALC], label=world["label"])  # the checker read something that needs a label the answer didn't
    assert v.state(mid, world["cy"]).json()["passed"] == 2
    assert v.state(mid, world["dee"]).status_code == 404
    assert v.check(mid, world["dee"]).status_code == 404
    assert v.s.get(f"/v1/spaces/{room}/verification", params={"viewer": world["dee"], "message_ids": mid}).status_code == 404

    v.s.post(f"/v1/spaces/{room}/members", json={"principal_id": world["eve"], "added_by": world["ada"]})
    v.s.post(f"/v1/spaces/{room}/join", json={"principal_id": world["eve"]})
    with v.db.tx() as conn:
        if not conn.execute("select 1 from space_member where space_id = %s and principal_id = %s", (room, world["eve"])).fetchone():
            conn.execute("insert into space_member values (%s, %s, 5)", (room, world["eve"]))
        conn.execute("update principal_group set group_id = %s where principal_id = %s", (f"x_{world['tag']}", world["cy"]))
    assert v.state(mid, world["eve"]).status_code == 404
    states = v.s.get(f"/v1/spaces/{room}/verification", params={"viewer": world["eve"], "message_ids": mid}).json()
    assert states == {"messages": {}}
    lost = v.state(mid, world["cy"]).json()  # can read the answer, no longer the source
    assert (lost["status"], lost["claims"], lost["can_check"]) == ("none", [], False)
    with v.db.tx() as conn:
        conn.execute("update principal_group set group_id = %s where principal_id = %s", (f"g_{world['tag']}", world["cy"]))


def test_an_answer_from_before_someone_joined_is_never_shown_to_an_agent(v, world):
    room = v.room(world["ada"])
    mid = v.answer(room, world["ada"], MIXED)
    with v.db.tx() as conn:
        conn.execute("insert into space_member values (%s, %s, 2)", (room, world["cy"]))
    v.check(mid, world["ada"])
    done = v.state(mid, world["ada"]).json()
    assert [c["verdict"] for c in done["claims"]] == ["supported", "unchecked"]
    assert "joined this room" in done["claims"][1]["note"]
    assert v.s.post("/v1/launches/claim", json={"limit": 20}).json() == []


def test_a_failed_run_an_edit_and_a_result_for_replaced_content(v, world):
    room = v.room(world["ada"])
    mid = v.answer(room, world["ada"], MIXED)
    v.check(mid, world["ada"])
    (c,) = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "model is down"}).raise_for_status()
    v.run("launch-outcomes")
    failed = v.state(mid, world["ada"]).json()
    assert failed["status"] == "failed" and failed["can_check"] and "model is down" not in failed["error"]
    v.check(mid, world["ada"])
    assert v.state(mid, world["ada"]).json()["status"] == "checking"

    # Someone edits the answer while the agent is working: its result is about words that are gone.
    with v.db.tx() as conn:
        conn.execute("update message set body = body || %s where message_id = %s", (json.dumps({"text": GOOD}), mid))
    stale = v.state(mid, world["ada"]).json()
    assert (stale["status"], stale["flagged"], stale["can_check"]) == ("stale", [], True)
    v.agent([CALC])
    assert v.state(mid, world["ada"]).json()["status"] == "stale"
    v.check(mid, world["ada"])
    assert v.state(mid, world["ada"]).json()["passed"] == 2


def test_who_may_turn_checking_on_and_the_firms_minimum(v, world):
    room = v.room(world["ada"], world["bo"])
    put = lambda who, mode: v.s.put(f"/v1/spaces/{room}/verification-setting", json={"principal_id": who, "mode": mode})
    get = lambda who: v.s.get(f"/v1/spaces/{room}/verification-setting", params={"viewer": who})
    assert put(world["bo"], "on").status_code == 403 and put(world["dee"], "on").status_code == 404
    assert put(world["ada"], "on").json()["effective"] == "on"
    assert get(world["bo"]).json() == {"mode": "on", "floor": "off", "effective": "on", "can_change": False}
    assert get(world["pat"]).status_code == 404  # no way in for an administrator

    config = lambda who, **kw: v.s.post("/v1/config/platform", json={"actor": who, "reason": "testing", **kw})
    assert config(world["lex"], verification_floor="required").status_code == 403
    try:
        assert config(world["pat"], verification_floor="required").json()["verification_floor"] == "required"
        # An unrelated change keeps it.
        assert config(world["pat"], max_concurrent_tasks_per_room=19).json()["verification_floor"] == "required"
        assert get(world["ada"]).json()["effective"] == "required" and get(world["ada"]).json()["mode"] == "on"
    finally:
        config(world["pat"], verification_floor="off", max_concurrent_tasks_per_room=20).raise_for_status()


def test_an_email_waits_for_its_check_and_each_failing_claim_needs_a_reason(v, world):
    room = v.room(world["ada"], world["bo"], mode="required")
    task, apr = v.email(room, world["ada"], MIXED + " Cash was $9 million.")
    early = v.decide(apr, world["ada"])
    assert early.status_code == 409 and "being checked" in early.json()["detail"]["reason"]
    v.run("verify-run")
    assert v.gate(apr, world["ada"]).json()["state"] == "waiting"
    assert v.decide(apr, world["ada"]).status_code == 409
    v.agent([{**CALC, "n": 2}, {"n": 3, "verdict": "not_supported", "reason": "No source gives cash."}])
    view = v.gate(apr, world["ada"]).json()
    assert (view["state"], view["can_decide"], view["check"]["passed"], view["check"]["total"]) == ("needs_look", True, 2, 3)
    blocked = v.decide(apr, world["ada"])
    assert blocked.status_code == 409 and "1 claim isn't backed" in blocked.json()["detail"]["reason"]

    accept = lambda who, n, reason: v.s.post(
        f"/v1/send-checks/approval/{apr['approval_id']}/accept", json={"principal_id": who, "n": n, "reason": reason}
    )
    assert accept(world["bo"], 3, "looks fine").status_code == 404  # not an approver
    assert accept(world["ada"], 1, "looks fine").status_code == 409  # already passes
    assert accept(world["ada"], 3, "   ").status_code == 422
    ok = accept(world["ada"], 3, "Confirmed with the CFO by phone").json()
    assert ok["state"] == "passed" and ok["claims"][2]["accepted_reason"] == "Confirmed with the CFO by phone"
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"
    with v.db.tx() as conn:
        audited = conn.execute(
            "select record from audit_event where stream = 'claim_acceptance' order by seq desc limit 1"
        ).fetchone()["record"]
    assert (audited["accepted_by"], audited["reason"]) == (world["ada"], "Confirmed with the CFO by phone")

    # The relay may send exactly that, and nothing else.
    ask = lambda digest: v.s.get(
        f"/v1/approvals/{apr['approval_id']}/send-check", params={"args_digest": digest}
    ).json()["allowed"]
    assert ask(apr["args_digest"]) and not ask("sha256:other")
    # A changed email is a new request with a check of its own.
    _, changed = v.email(room, world["ada"], "Net leverage is 4.9x.", task=task)
    assert changed["approval_id"] != apr["approval_id"] and v.decide(changed, world["ada"]).status_code == 409
    assert v.decide(changed, world["ada"], allow=False).json()["status"] == "declined"  # sending it back is always possible


def test_an_email_with_nothing_wrong_passes_and_rooms_without_the_rule_are_unchanged(v, world):
    _, free = v.email(v.room(world["ada"]), world["ada"], "Net leverage is 9.9x.")
    assert v.gate(free, world["ada"]).json()["required"] is False
    assert v.decide(free, world["ada"]).json()["status"] == "approved"
    _, apr = v.email(v.room(world["ada"], mode="required"), world["ada"], GOOD)
    v.run("verify-run")
    assert v.gate(apr, world["ada"]).json()["state"] == "passed"
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"


def test_fenced_and_unclosed_code_blocks_cannot_bypass_email_verification_gate(v, world):
    room = v.room(world["ada"], world["bo"], mode="required")
    fenced = "Summary table:\n```\nNorthwind leverage is 9.9x and EBITDA is $999M.\n```\n"
    _, apr = v.email(room, world["ada"], fenced)
    v.run("verify-run")
    assert v.decide(apr, world["ada"]).status_code == 409
    assert len(v.gate(apr, world["ada"]).json()["claims"]) >= 1

    unclosed = "Summary:\n~~~\nNorthwind leverage is 9.9x and EBITDA is $999M.\n"
    _, apr2 = v.email(room, world["ada"], unclosed)
    v.run("verify-run")
    assert v.decide(apr2, world["ada"]).status_code == 409
    assert len(v.gate(apr2, world["ada"]).json()["claims"]) >= 1

    # Even an already-stored pre-fix 0-claim check on fenced text cannot pass the gate.
    with v.db.tx() as conn:
        conn.execute(
            """update content_check set status = 'done', claims_total = 0, claims_passed = 0
               where subject_kind = 'approval' and subject_id = %s and current""",
            (apr["approval_id"],),
        )
        conn.execute(
            """delete from content_claim where check_id in (
                 select check_id from content_check where subject_kind = 'approval' and subject_id = %s and current)""",
            (apr["approval_id"],),
        )
    assert v.decide(apr, world["ada"]).status_code == 409
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "stop"})


def test_the_rule_covers_what_was_already_waiting_or_approved_and_turning_it_off_frees_nothing(v, world):
    room = v.room(world["ada"])
    _task, waiting = v.email(room, world["ada"], "Net leverage is 4.9x.")
    done_task, done = v.email(room, world["ada"], "Leverage is 5.9x.")
    assert v.decide(done, world["ada"]).json()["status"] == "approved"
    v.s.put(f"/v1/spaces/{room}/verification-setting", json={"principal_id": world["ada"], "mode": "required"}).raise_for_status()
    assert v.decide(waiting, world["ada"]).status_code == 409
    v.run("verify-pending-sends")
    assert v.gate(waiting, world["ada"]).json()["check"]["status"] == "queued"
    _, again = v.email(room, world["ada"], "Leverage is 5.9x.", task=done_task)
    assert (again["approval_id"], again["status"]) == (done["approval_id"], "pending")

    v.s.put(f"/v1/spaces/{room}/verification-setting", json={"principal_id": world["ada"], "mode": "off"}).raise_for_status()
    assert v.decide(waiting, world["ada"]).status_code == 409
    v.run("verify-run")
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "stop"})


def test_send_check_blocks_when_verification_becomes_required_after_approval(v, world):
    room = v.room(world["ada"], world["bo"])
    _, apr = v.email(room, world["ada"], "Northwind leverage is 9.9x.")
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"
    # Before flip, relay send-check permits it.
    ok_before = v.s.get(
        f"/v1/approvals/{apr['approval_id']}/send-check", params={"args_digest": apr["args_digest"]}
    ).json()
    assert ok_before["allowed"] is True
    # Room turns verification to required before relay drains outbox -> send-check must block.
    v.s.put(f"/v1/spaces/{room}/verification-setting", json={"principal_id": world["ada"], "mode": "required"}).raise_for_status()
    blocked = v.s.get(
        f"/v1/approvals/{apr['approval_id']}/send-check", params={"args_digest": apr["args_digest"]}
    ).json()
    assert blocked["allowed"] is False


def test_fork_space_cannot_bypass_required_verification_for_sharing_or_release(v, world):
    room_a = v.room(world["ada"], mode="required")
    room_b = v.room(world["ada"], world["bo"])
    msg_a = v.answer(room_a, world["ada"], "Northwind leverage is 9.9x.")

    # Direct share blocked.
    assert v.s.post(f"/v1/messages/{msg_a}/share", json={"shared_by": world["ada"], "target_space_id": room_b}).status_code == 409

    # Fork Room A into a personal space: verification mode is inherited AND forked answer cannot be shared.
    fork1 = v.s.post(
        f"/v1/spaces/{room_a}/fork", json={"actor": world["ada"], "up_to_message_id": msg_a, "name": "Fork 1"}
    ).json()["space_id"]
    assert v.s.get(f"/v1/spaces/{fork1}/verification-setting", params={"viewer": world["ada"]}).json()["mode"] == "required"
    fork1_msg = next(
        m for m in v.s.get(f"/v1/spaces/{fork1}/messages", params={"viewer": world["ada"]}).json() if m["kind"] == "agent"
    )
    assert (
        v.s.post(f"/v1/messages/{fork1_msg['message_id']}/share", json={"shared_by": world["ada"], "target_space_id": room_b}).status_code
        == 409
    )

    # Even if the owner lowers their personal fork back to 'off' (or forks a second time), sharing and release stay gated.
    v.s.put(f"/v1/spaces/{fork1}/verification-setting", json={"principal_id": world["ada"], "mode": "off"}).raise_for_status()
    assert (
        v.s.post(f"/v1/messages/{fork1_msg['message_id']}/share", json={"shared_by": world["ada"], "target_space_id": room_b}).status_code
        == 409
    )
    fork2 = v.s.post(
        f"/v1/spaces/{fork1}/fork", json={"actor": world["ada"], "up_to_message_id": fork1_msg["message_id"], "name": "Fork 2"}
    ).json()["space_id"]
    fork2_msg = next(
        m for m in v.s.get(f"/v1/spaces/{fork2}/messages", params={"viewer": world["ada"]}).json() if m["kind"] == "agent"
    )
    assert (
        v.s.post(f"/v1/messages/{fork2_msg['message_id']}/share", json={"shared_by": world["ada"], "target_space_id": room_b}).status_code
        == 409
    )
    rel = v.s.post(
        "/v1/releases",
        json={
            "source_message_id": fork1_msg["message_id"], "target_space_id": room_b, "requested_by": world["ada"],
            "redacted_text": "Northwind leverage is 9.9x.", "justification": "Try release from fork",
        },
    ).json()
    assert v.s.post(f"/v1/releases/{rel['release_id']}/decide", json={"approver": world["lex"], "allow": True}).status_code == 409

    # A verified answer from Room A that is then forked CAN still be shared.
    good_a = v.answer(room_a, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(good_a, world["ada"]).json()["passed"] == 2
    fork_ok = v.s.post(
        f"/v1/spaces/{room_a}/fork", json={"actor": world["ada"], "up_to_message_id": good_a, "name": "Verified Fork"}
    ).json()["space_id"]
    fork_ok_msg = next(
        m for m in v.s.get(f"/v1/spaces/{fork_ok}/messages", params={"viewer": world["ada"]}).json()
        if m["kind"] == "agent" and m["body"].get("text") == GOOD
    )
    assert (
        v.s.post(f"/v1/messages/{fork_ok_msg['message_id']}/share", json={"shared_by": world["ada"], "target_space_id": room_b}).status_code
        == 200
    )
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "stop"})


def test_email_checker_cannot_confirm_claims_using_sources_unreadable_by_recipients(v, world):
    from session_svc.approval_engine import _args_digest

    # Ada has g_{tag} (world["label"]); Bo does not.
    room = v.room(world["ada"], mode="required")
    t = v.task(room, world["ada"])
    args = {"to": [world["bo"]], "subject": "Update", "body": "Project Falcon EBITDA is $344M."}
    apr = v.s.post(
        "/v1/approvals",
        json={
            "task_id": t, "tool": "actions.email_send", "args_digest": _args_digest(args),
            "summary": {"action": "Send email", **args},
        },
    ).json()
    v.run("verify-run")
    launched = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    with v.db.tx() as conn:
        chk_id = conn.execute(
            "select check_id from content_check where subject_kind = 'approval' and subject_id = %s and current",
            (apr["approval_id"],),
        ).fetchone()["check_id"]
    checker = next(c for c in launched if v.s.get(f"/v1/tasks/{c['task_id']}").json()["purpose_ref"] == chk_id)
    v.read(checker["task_id"], text="Project Falcon EBITDA is $344M.", ref="deal-falcon#0", label=world["label"])
    v.s.post(
        f"/v1/tasks/{checker['task_id']}/result",
        json={
            "result": {
                "claims": [{
                    "n": 1, "verdict": "supported", "reason": "Found in deal doc.",
                    "sources": [{"server": "docs", "object_ref": "deal-falcon#0", "quote": "Project Falcon EBITDA is $344M."}],
                }]
            }
        },
    ).raise_for_status()
    v.run("launch-outcomes")
    gate = v.gate(apr, world["ada"]).json()
    assert gate["state"] != "passed" and gate["claims"][0]["verdict"] == "unsupported"
    assert v.decide(apr, world["ada"]).status_code == 409

    # Also test post-check revocation: Cy can read world["label"] at check time, then loses the group before send-check.
    t2 = v.task(room, world["ada"])
    v.read(t2, text="Project Falcon EBITDA is $344M.", ref="deal-falcon#1", label=world["label"])
    args2 = {"to": [world["cy"]], "subject": "Update", "body": "Project Falcon EBITDA is $344M."}
    apr2 = v.s.post(
        "/v1/approvals",
        json={
            "task_id": t2, "tool": "actions.email_send", "args_digest": _args_digest(args2),
            "summary": {"action": "Send email", **args2},
        },
    ).json()
    v.run("verify-run")
    assert v.gate(apr2, world["ada"]).json()["state"] == "passed"
    with v.db.tx() as conn:
        conn.execute("delete from principal_group where principal_id = %s", (world["cy"],))
    try:
        assert v.gate(apr2, world["ada"]).json()["state"] != "passed"
        assert v.decide(apr2, world["ada"]).status_code == 409
    finally:
        with v.db.tx() as conn:
            conn.execute(
                "insert into principal_group (principal_id, group_id) values (%s, %s) on conflict do nothing",
                (world["cy"], f"g_{world['tag']}"),
            )


def test_when_checking_cannot_run_the_email_stays_blocked_and_says_why(v, world):
    room = v.room(world["ada"], mode="required")
    _, apr = v.email(room, world["ada"], MIXED)
    v.run("verify-run")
    (c,) = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "no model"}).raise_for_status()
    v.run("launch-outcomes")
    view = v.gate(apr, world["ada"]).json()
    assert (view["state"], view["message"]) == ("failed", "The check stopped before it finished. Try again.")
    assert v.decide(apr, world["ada"]).status_code == 409
    accept = v.s.post(
        f"/v1/send-checks/approval/{apr['approval_id']}/accept", json={"principal_id": world["ada"], "n": 2, "reason": "fine"}
    )
    assert accept.status_code == 409  # an unfinished check can't be waved through
    v.s.post(f"/v1/send-checks/approval/{apr['approval_id']}/retry", json={"principal_id": world["ada"]}).raise_for_status()
    v.run("verify-run")
    v.agent([CALC])
    assert v.decide(apr, world["ada"]).json()["status"] == "approved"


def test_an_agent_that_never_starts_fails_the_check_in_the_end(v, world):
    room = v.room(world["ada"])
    mid = v.answer(room, world["ada"], MIXED)
    v.check(mid, world["ada"])
    with v.db.tx() as conn:
        conn.execute("update content_check set created_at = now() - interval '1 hour' where subject_id = %s", (mid,))
    v.run("verify-run")
    assert "too long" in v.state(mid, world["ada"]).json()["error"]
    assert v.s.post("/v1/launches/claim", json={"limit": 20}).json() == []


def test_content_that_does_not_match_the_request_can_never_be_approved(v, world):
    room = v.room(world["ada"], mode="required")
    t = v.task(room, world["ada"])
    v.read(t)
    apr = v.s.post(
        "/v1/approvals",
        json={"task_id": t, "tool": "actions.email_send", "args_digest": "sha256:something-else",
              "summary": {"to": [world["ada"]], "subject": "Hi", "body": GOOD}},
    ).json()  # fmt: skip
    v.run("verify-run")
    assert v.gate(apr, world["ada"]).json()["state"] == "failed"
    assert v.decide(apr, world["ada"]).status_code == 409


def test_an_approver_who_cannot_read_the_sources_sees_the_score_but_no_passages(v, world):
    room = v.room(world["ada"], world["cy"], mode="required")
    t = v.task(room, world["ada"])
    v.read(t, label=world["label"])
    _, apr = v.email(room, world["ada"], GOOD, task=t)
    v.run("verify-run")
    # Non-member compliance_admin has no automatic view into a private room's requester-only approval.
    assert v.gate(apr, world["lex"]).status_code == 404

    # When a stage actually assigns Compliance to decide it, Compliance sees the score & claims, never the private sources.
    with v.db.tx() as conn:
        conn.execute(
            "update approval set stages = %s, current_stage = 0 where approval_id = %s",
            (json.dumps([{"role": "compliance", "status": "pending"}]), apr["approval_id"]),
        )
        conn.execute("delete from principal_group where principal_id = %s", (world["lex"],))
    mine, officer = v.gate(apr, world["ada"]).json(), v.gate(apr, world["lex"]).json()
    assert mine["claims"][0]["evidence"] and officer["claims"][0]["evidence"] == []
    assert officer["check"]["passed"] == 2 and officer["can_decide"] is True

    # Even if check.label_ids is empty (unlabelled personal/private room docs), a non-member compliance decider still gets no sources.
    ps = v.room(world["ada"], mode="required", kind="personal")
    t_ps = v.task(ps, world["ada"])
    v.read(t_ps, label=world["free"])
    _, apr_ps = v.email(ps, world["ada"], GOOD, task=t_ps)
    v.run("verify-run")
    assert v.gate(apr_ps, world["lex"]).status_code == 404
    with v.db.tx() as conn:
        conn.execute(
            "update approval set stages = %s, current_stage = 0 where approval_id = %s",
            (json.dumps([{"role": "compliance", "status": "pending"}]), apr_ps["approval_id"]),
        )
    ps_officer = v.gate(apr_ps, world["lex"]).json()
    assert ps_officer["check"]["passed"] == 2 and ps_officer["claims"][0]["evidence"] == []

    # Deactivated principal cannot read send-check claims.
    with v.db.tx() as conn:
        conn.execute("update principal set active = false where principal_id = %s", (world["ada"],))
    try:
        assert v.gate(apr_ps, world["ada"]).status_code == 403
    finally:
        with v.db.tx() as conn:
            conn.execute("update principal set active = true where principal_id = %s", (world["ada"],))


def test_a_release_to_another_room_is_checked_too(v, world):
    room, wide = v.room(world["ada"], mode="required"), v.room(world["ada"], world["bo"])
    mid = v.answer(room, world["ada"], GOOD)
    rel = v.s.post(
        "/v1/releases",
        json={"source_message_id": mid, "target_space_id": wide, "requested_by": world["ada"],
              "redacted_text": "Net leverage is 4.1x. Cash was $9 million.", "justification": "For the wider team"},
    ).json()  # fmt: skip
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
    assert v.s.post(url, json={"principal_id": world["lex"], "n": 2, "reason": "Public number"}).status_code == 200
    assert decide().json()["status"] == "approved"


def test_desk_approval_of_answers_and_files(v, world):
    room = v.room(world["ada"], world["bo"])
    mid = v.answer(room, world["ada"], GOOD)
    post = lambda who, kind, ref, note="": v.s.post(
        "/v1/desk-approvals", json={"principal_id": who, "subject_kind": kind, "subject_id": ref, "note": note}
    )
    first = post(world["ada"], "message", mid, "Read the source").json()["approvals"]  # asking an agent isn't writing it
    assert [(a["approved_by"], a["note"], a["mine"]) for a in first] == [(world["ada"], "Read the source", True)]
    assert len(post(world["ada"], "message", mid).json()["approvals"]) == 1  # once each
    assert post(world["dee"], "message", mid).status_code == 404
    aid = first[0]["desk_approval_id"]
    assert v.s.post(f"/v1/desk-approvals/{aid}/withdraw", json={"principal_id": world["bo"]}).status_code == 403
    assert v.s.post(f"/v1/desk-approvals/{aid}/withdraw", json={"principal_id": world["ada"]}).status_code == 200
    assert v.state(mid, world["bo"]).json()["approvals"] == []

    from session_svc.stored_files import StoredFile, save_artifact

    file = StoredFile(uri="file:///tmp/x", name="Model.xlsx", kind="xlsx", size_bytes=1, meta={"raw_sha256": "a"})
    with v.db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        one = save_artifact(conn, file, space=space, saved_by=world["ada"])["artifact_id"]
    assert post(world["ada"], "artifact", one).status_code == 403
    assert post(world["bo"], "artifact", one).status_code == 201
    seen = lambda ref, who: v.s.get(
        "/v1/desk-approvals", params={"viewer": who, "subject_kind": "artifact", "subject_id": ref}
    ).json()
    assert len(seen(one, world["ada"])["approvals"]) == 1
    with v.db.tx() as conn:
        parent = conn.execute("select * from artifact where artifact_id = %s", (one,)).fetchone()
        two = save_artifact(conn, file, space=space, saved_by=world["bo"], revises=parent)["artifact_id"]
    assert seen(one, world["ada"])["approvals"] == [] and seen(two, world["ada"])["approvals"] == []
    assert post(world["bo"], "artifact", one).status_code == 403  # no longer the latest
    assert post(world["ada"], "artifact", two).status_code == 403  # wrote the version this one builds on

    # A restricted newer version that Bo cannot read must not be disclosed via "newer version".
    with v.db.tx() as conn:
        base_v1 = save_artifact(conn, file, space=space, saved_by=world["ada"], label_ids=[world["free"]])
        parent_row = conn.execute("select * from artifact where artifact_id = %s", (base_v1["artifact_id"],)).fetchone()
        save_artifact(conn, file, space=space, saved_by=world["ada"], label_ids=[world["label"]], revises=parent_row)
    bo_check = seen(base_v1["artifact_id"], world["bo"])
    assert bo_check["can_approve"] is True and bo_check["why_not"] is None
    bo_sign = post(world["bo"], "artifact", base_v1["artifact_id"])
    assert bo_sign.status_code == 201 and "newer version" not in bo_sign.text.lower()


def test_reporting_a_wrong_citation(v, world):
    room = v.room(world["ada"], world["cy"])
    mid = v.answer(room, world["ada"], GOOD)
    v.check(mid, world["ada"])
    post = lambda who, **kw: v.s.post(
        "/v1/citation-reports", json={"principal_id": who, "message_id": mid, "reason": "That is gross leverage", **kw}
    )
    out = post(world["cy"], claim_n=1).json()["reports"]
    assert (out[0]["claim_n"], out[0]["object_ref"], out[0]["reported_by"]) == (1, "doc-review#0", world["cy"])
    ref = {"server": "docs", "object_ref": "doc-review#0", "quote": "4.1x"}
    assert len(post(world["ada"], evidence=ref).json()["reports"]) == 2
    assert post(world["dee"], claim_n=1).status_code == 404
    assert post(world["ada"], claim_n=99).status_code == 404
    assert post(world["ada"]).status_code == 422
    assert post(world["ada"], evidence=ref, reason="bad\x00reason").status_code == 400
    with v.db.tx() as conn:
        told = conn.execute("select principal_id from notification where kind = 'citation.reported' and space_id = %s", (room,))
        assert [r["principal_id"] for r in told.fetchall()] == [world["ada"]]


def test_citation_report_keeps_check_labels_and_never_launders_restricted_evidence(v, world):
    # Ada has g_{tag} (world["label"]); Bo does not.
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

    # Ada (who holds world["label"]) reports the citation on claim 1.
    rpt = v.s.post(
        "/v1/citation-reports",
        json={"principal_id": world["ada"], "message_id": mid, "claim_n": 1, "reason": "Wrong restricted source"},
    )
    assert rpt.status_code == 201 and len(rpt.json()["reports"]) == 1

    # Bo must see neither the report nor the quote, and must not receive a notification carrying the check's labels.
    bo_after = v.state(mid, world["bo"]).json()
    assert secret_quote not in json.dumps(bo_after) and bo_after["reports"] == []
    with v.db.tx() as conn:
        row = conn.execute("select label_ids from citation_report where message_id = %s", (mid,)).fetchone()
        assert world["label"] in row["label_ids"]
        notifs = conn.execute(
            "select * from notification where principal_id = %s and kind = 'citation.reported' and space_id = %s",
            (world["bo"], room),
        ).fetchall()
        assert notifs == []
        # Even a legacy pre-fix report row with empty label_ids but claim_n set is hidden from Bo.
        conn.execute("update citation_report set label_ids = '{}' where message_id = %s", (mid,))
    assert v.state(mid, world["bo"]).json()["reports"] == []


def test_workbook_findings_belong_to_one_version(v, world):
    from session_svc.stored_files import StoredFile, save_artifact

    room = v.room(world["ada"], world["bo"])
    with v.db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        file = StoredFile(uri="file:///tmp/x", name="Model.xlsx", kind="xlsx", size_bytes=1)
        art = save_artifact(conn, file, space=space, saved_by=world["ada"], label_ids=[world["label"]])["artifact_id"]
    url = f"/v1/artifacts/{art}/workbook-check"
    assert v.s.get(url, params={"viewer": world["ada"]}).json()["status"] == "none"
    finding = {"kind": "typed_over", "severity": "high", "sheet": "P&L", "cell": "C14", "message": "C14 is a typed number"}
    body = {"principal_id": world["ada"], "findings": [finding], "formulas": 12, "sheets": 2, "content_sha256": "sha256:abc"}
    assert v.s.post(url, json=body).json()["findings"] == [finding]
    again = v.s.post(url, json={**body, "findings": []}).json()
    assert (again["status"], again["findings"], again["formulas"]) == ("done", [], 12)
    assert v.s.get(url, params={"viewer": world["bo"]}).status_code == 404  # lacks the file's label
    assert v.s.post(url, json={**body, "principal_id": world["dee"]}).status_code == 404


def test_model_quality_shows_totals_for_groups_large_enough_only(v, world):
    model = f"lab/model-{world['tag']}"
    usage = {"total_tokens": 1000, "latency_ms": 2000, "models": {model: {"total_tokens": 900}, "lab/other": {"total_tokens": 100}}}
    room = v.room(world["ada"], world["cy"], world["dee"], mode="on")
    for who in ("ada", "cy", "ada", "cy"):
        last = v.answer(room, world[who], GOOD, usage=usage)
    get = lambda who, days=30: v.s.get("/v1/model-quality", params={"viewer": who, "days": days})
    mine = lambda: [r for r in get(world["pat"]).json()["rows"] if r["model"] == model]
    assert mine() == []  # four answers, two people
    v.answer(room, world["ada"], GOOD, usage=usage)
    assert mine() == []  # enough answers, still two people
    v.answer(room, world["dee"], GOOD, usage=usage)
    v.run("verify-new-answers", *["verify-run"] * 3)
    v.s.post("/v1/desk-approvals", json={"principal_id": world["cy"], "subject_kind": "message", "subject_id": last})
    v.s.post("/v1/citation-reports", json={"principal_id": world["cy"], "message_id": last, "claim_n": 1, "reason": "wrong one"})
    (row,) = mine()
    assert row["role"] == "lead" and (row["answers"], row["checked"], row["claims"], row["claims_supported"]) == (6, 6, 12, 12)
    assert (row["claims_by_agent"], row["bad_citations"], row["desk_approved"]) == (0, 1, 1)
    assert (row["avg_tokens"], row["avg_ms"], row["small_sample"]) == (1000, 2000, True)
    assert get(world["ada"]).status_code == 403 and get(world["lex"]).status_code == 403
    assert get(world["pat"], 29).status_code == 400


def test_share_blocks_verified_answer_whose_check_rests_on_sources_target_room_cannot_read(v, world):
    """Leftover 1: In a required-check room, sharing an unlabelled answer whose passing check relies on
    restricted sources unreadable by the target room must be blocked by send_gate.message_egress_block."""
    src_room = v.room(world["ada"], mode="required")
    # Target room includes Bo, who lacks world["label"]
    target_room = v.room(world["ada"], world["bo"], mode="off")
    # Peer room only has Ada (who HAS world["label"]) -> sharing allowed
    peer_room = v.room(world["ada"], mode="off")

    mid = v.answer(src_room, world["ada"], GOOD)
    # Simulate an unlabelled message whose passing check relied on a restricted source (world["label"]).
    v.run("verify-new-answers", "verify-run")
    assert v.state(mid, world["ada"]).json()["status"] == "done"
    with v.db.tx() as conn:
        conn.execute("update message set label_ids = '{}' where message_id = %s", (mid,))
        conn.execute(
            "update read_log set label_id = %s where root_task_id = (select task_id from message where message_id = %s)",
            (world["label"], mid),
        )
        conn.execute(
            "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
            ([world["label"]], mid),
        )

    blocked = v.s.post(
        f"/v1/messages/{mid}/share",
        json={"target_space_id": target_room, "shared_by": world["ada"]},
    )
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["detail"]["error"] == "check_required"
    assert "target room" in blocked.json()["detail"]["reason"].lower()

    allowed = v.s.post(
        f"/v1/messages/{mid}/share",
        json={"target_space_id": peer_room, "shared_by": world["ada"]},
    )
    assert allowed.status_code == 200, allowed.text


def test_provenance_follows_multi_hop_shares_forks_redirects_and_old_copies(v, world):
    """Finding 5: verification rules and check source labels follow answers across any mix of hops
    (share -> share, share -> fork -> share, off -> required -> off, personal redirects, and old unmarked copies)."""
    src_room = v.room(world["ada"], mode="required")
    personal = v.s.post(
        "/v1/spaces", json={"kind": "personal", "name": "Ada Personal", "created_by": world["ada"]}
    ).json()["space_id"]
    peer_room = v.room(world["ada"], mode="off")
    target_room = v.room(world["ada"], world["bo"], mode="off")  # Bo lacks world["label"]

    # 1. Verified unlabelled answer whose check rests on world["label"]: 2-hop and 3-hop shares stay blocked for Bo.
    mid = v.answer(src_room, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(mid, world["ada"]).json()["status"] == "done"
    with v.db.tx() as conn:
        conn.execute("update message set label_ids = '{}' where message_id = %s", (mid,))
        conn.execute(
            "update read_log set label_id = %s where root_task_id = (select task_id from message where message_id = %s)",
            (world["label"], mid),
        )
        conn.execute(
            "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
            ([world["label"]], mid),
        )

    assert v.s.post(f"/v1/messages/{mid}/share", json={"target_space_id": target_room, "shared_by": world["ada"]}).status_code == 409
    hop1 = v.s.post(f"/v1/messages/{mid}/share", json={"target_space_id": personal, "shared_by": world["ada"]})
    assert hop1.status_code == 200, hop1.text
    hop1_id = hop1.json()["message_id"]

    # Hop 2: personal -> Room B (with Bo) must be blocked with 409.
    hop2_blocked = v.s.post(f"/v1/messages/{hop1_id}/share", json={"target_space_id": target_room, "shared_by": world["ada"]})
    assert hop2_blocked.status_code == 409 and hop2_blocked.json()["detail"]["error"] == "check_required"

    # Hop 2 -> Hop 3: personal -> peer_room (Ada only, allowed) -> Room B (blocked).
    hop2_peer = v.s.post(f"/v1/messages/{hop1_id}/share", json={"target_space_id": peer_room, "shared_by": world["ada"]})
    assert hop2_peer.status_code == 200, hop2_peer.text
    hop3_blocked = v.s.post(
        f"/v1/messages/{hop2_peer.json()['message_id']}/share",
        json={"target_space_id": target_room, "shared_by": world["ada"]},
    )
    assert hop3_blocked.status_code == 409 and hop3_blocked.json()["detail"]["error"] == "check_required"

    # Share -> fork -> share also preserves check labels (both on the forked row and via provenance).
    forked_personal = v.s.post(
        f"/v1/spaces/{personal}/fork", json={"actor": world["ada"], "up_to_message_id": hop1_id, "name": "Forked Personal"}
    ).json()["space_id"]
    forked_copy = next(
        m for m in v.s.get(f"/v1/spaces/{forked_personal}/messages", params={"viewer": world["ada"]}).json() if m["kind"] == "agent"
    )
    assert world["label"] in forked_copy["label_ids"]
    assert forked_copy["body"].get("verification_required") is True
    assert (
        v.s.post(
            f"/v1/messages/{forked_copy['message_id']}/share",
            json={"target_space_id": target_room, "shared_by": world["ada"]},
        ).status_code
        == 409
    )

    # Release requested from a shared copy inherits check_labels onto the release check.
    rel = v.s.post(
        "/v1/releases",
        json={
            "source_message_id": hop1_id,
            "target_space_id": target_room,
            "requested_by": world["ada"],
            "redacted_text": "Net leverage is 4.1x.",
            "justification": "Release from shared copy",
        },
    ).json()
    with v.db.tx() as conn:
        rchk = conn.execute(
            "select label_ids, required from content_check where subject_kind = 'release' and subject_id = %s and current",
            (rel["release_id"],),
        ).fetchone()
        assert rchk and rchk["required"] is True and world["label"] in rchk["label_ids"]

    # 2. Check labels still follow multi-hop shares even when the origin room is mode='on' (not 'required').
    on_room = v.room(world["ada"], mode="on")
    on_mid = v.answer(on_room, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    with v.db.tx() as conn:
        conn.execute("update message set label_ids = '{}' where message_id = %s", (on_mid,))
        conn.execute(
            "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
            ([world["label"]], on_mid),
        )
    on_hop1 = v.s.post(f"/v1/messages/{on_mid}/share", json={"target_space_id": personal, "shared_by": world["ada"]})
    assert on_hop1.status_code == 200, on_hop1.text
    assert (
        v.s.post(
            f"/v1/messages/{on_hop1.json()['message_id']}/share",
            json={"target_space_id": target_room, "shared_by": world["ada"]},
        ).status_code
        == 409
    )

    # 3. Strictest rule applies anywhere along the chain (off -> required -> fork -> off -> share).
    off_origin = v.room(world["ada"], mode="off")
    req_mid_room = v.room(world["ada"], mode="required")
    orig_unverified = v.answer(off_origin, world["ada"], GOOD)
    shared_into_req = v.s.post(
        f"/v1/messages/{orig_unverified}/share", json={"target_space_id": req_mid_room, "shared_by": world["ada"]}
    )
    assert shared_into_req.status_code == 200
    s_req_id = shared_into_req.json()["message_id"]
    fork_from_req = v.s.post(
        f"/v1/spaces/{req_mid_room}/fork", json={"actor": world["ada"], "up_to_message_id": s_req_id, "name": "Req Fork"}
    ).json()["space_id"]
    v.s.put(f"/v1/spaces/{fork_from_req}/verification-setting", json={"principal_id": world["ada"], "mode": "off"}).raise_for_status()
    fork_req_msg = next(
        m for m in v.s.get(f"/v1/spaces/{fork_from_req}/messages", params={"viewer": world["ada"]}).json() if m["kind"] == "agent"
    )
    assert (
        v.s.post(
            f"/v1/messages/{fork_req_msg['message_id']}/share",
            json={"target_space_id": target_room, "shared_by": world["ada"]},
        ).status_code
        == 409
    )
    # Once the original answer is checked and passes (with readable sources), sharing clears!
    v.check(orig_unverified, world["ada"])
    assert (
        v.s.post(
            f"/v1/messages/{fork_req_msg['message_id']}/share",
            json={"target_space_id": target_room, "shared_by": world["ada"]},
        ).status_code
        == 200
    )

    # 4. Personal-workspace redirect & old copies lacking verification_required / origin_space_id are still traced.
    unchecked_in_req = v.answer(src_room, world["ada"], "Northwind leverage is 9.9x.")
    with v.db.tx() as conn:
        src_row = conn.execute("select * from message where message_id = %s", (unchecked_in_req,)).fetchone()
        # Simulate an old personal-workspace redirect (only task_id, no origin_space_id or verification_required)
        old_redirect_id = f"msg_oldred_{world['tag']}"
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
               values (%s, %s, 1, %s, 'agent', %s, '{}', %s)""",
            (old_redirect_id, personal, src_row["author"], json.dumps({"text": "Northwind leverage is 9.9x."}), src_row["task_id"]),
        )
        # Simulate an old fork copy (only forked_from_message_id, no verification_required or forked_from_space_id)
        old_fork_id = f"msg_oldfrk_{world['tag']}"
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
               values (%s, %s, 1, %s, 'agent', %s, '{}', null)""",
            (
                old_fork_id,
                peer_room,
                src_row["author"],
                json.dumps({"text": "Northwind leverage is 9.9x.", "forked_from_message_id": old_redirect_id}),
            ),
        )
    assert (
        v.s.post(f"/v1/messages/{old_redirect_id}/share", json={"target_space_id": target_room, "shared_by": world["ada"]}).status_code
        == 409
    )
    assert (
        v.s.post(f"/v1/messages/{old_fork_id}/share", json={"target_space_id": target_room, "shared_by": world["ada"]}).status_code
        == 409
    )

    # 5. Released copy provenance: approved release passes bridge egress in its room; a non-released copy pointing to
    #    release_id/source_message_id still traces back to the origin room and check labels.
    v.run("verify-run")
    approved_rel = v.s.post(
        f"/v1/releases/{rel['release_id']}/decide", json={"approver": world["lex"], "allow": True}
    )
    assert approved_rel.status_code == 200, approved_rel.text
    rel_msg_id = approved_rel.json()["released_message_id"]
    from session_svc.send_gate import message_egress_block

    with v.db.tx() as conn:
        rel_msg = conn.execute("select * from message where message_id = %s", (rel_msg_id,)).fetchone()
        assert message_egress_block(conn, rel_msg) is None
        # A non-released copy pointing to release_id/source_message_id cannot escape target_space_id check-label enforcement.
        pseudo_copy = {**rel_msg, "message_id": f"msg_relcopy_{world['tag']}", "body": {"text": "Net leverage is 4.1x.", "release_id": rel["release_id"]}}
        assert message_egress_block(conn, pseudo_copy, target_space_id=target_room) is not None

    # 6. Forking a room containing an unlabelled message whose check rests on world["label"] skips that message for Bo.
    shared_room = v.room(world["ada"], world["bo"], mode="on")
    sec_in_shared = v.answer(shared_room, world["ada"], GOOD, label=world["free"])
    v.run("verify-new-answers", "verify-run")
    with v.db.tx() as conn:
        conn.execute("update message set label_ids = '{}' where message_id = %s", (sec_in_shared,))
        conn.execute(
            "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
            ([world["label"]], sec_in_shared),
        )
    bo_fork = v.s.post(
        f"/v1/spaces/{shared_room}/fork", json={"actor": world["bo"], "up_to_message_id": sec_in_shared, "name": "Bo Fork"}
    ).json()["space_id"]
    bo_fork_agents = [
        m for m in v.s.get(f"/v1/spaces/{bo_fork}/messages", params={"viewer": world["bo"]}).json() if m["kind"] == "agent"
    ]
    assert bo_fork_agents == []


def test_progressive_stage1_counts_and_all_claim_spans(v, world):
    """Space & message verification states expose all checked claim spans (passing + flagged)
    and surface Stage-1 deterministic rule progress while the checker agent is still running."""
    # Drain any leftover queued checks and launches from earlier tests in this module.
    for _ in range(10):
        v.run("verify-new-answers", "verify-run")
        if not v.s.post("/v1/launches/claim", json={"limit": 20}).json():
            break

    room = v.room(world["ada"], mode="on")
    mid = v.answer(room, world["ada"], MIXED)
    v.run("verify-new-answers", "verify-run")

    # While checker agent is still running on claim 2 ("14.6%"), claim 1 ("4.1x") is already settled by rules.
    in_flight = v.s.get(
        f"/v1/spaces/{room}/verification", params={"viewer": world["ada"], "message_ids": mid}
    ).json()["messages"][mid]
    assert in_flight["status"] == "checking"
    assert in_flight["total"] == 2
    assert in_flight["passed"] == 1
    assert in_flight["pending"] == 1
    assert len(in_flight["spans"]) == 2
    assert in_flight["spans"][0]["passes"] is True
    assert in_flight["spans"][0]["waiting"] is False
    assert in_flight["spans"][0]["method"] == "rule"
    assert in_flight["spans"][1]["waiting"] is True
    assert in_flight["flagged"] == []

    # Finish checker agent with a verified calculation for claim 2
    v.agent([
        {
            "n": 2,
            "verdict": "calculated",
            "reason": "14.6% is (4.1 - 3.5) / 4.1.",
            "calculations": [
                {
                    "expression": "(cur - tgt) / cur * 100",
                    "inputs": [
                        {"name": "cur", "value": "4.1x", "server": "docs", "object_ref": "doc-review#0", "quote": "taking net leverage to 4.1x"},
                        {"name": "tgt", "value": "3.5x", "server": "docs", "object_ref": "doc-review#0", "quote": "Management targets 3.5x"},
                    ],
                }
            ],
        }
    ])
    v.run("launch-outcomes")

    done = v.s.get(
        f"/v1/spaces/{room}/verification", params={"viewer": world["ada"], "message_ids": mid}
    ).json()["messages"][mid]
    assert done["status"] == "done"
    assert done["total"] == 2
    assert done["passed"] == 2
    assert done["pending"] == 0
    assert len(done["spans"]) == 2
    assert done["spans"][1]["verdict"] == "calculated"
    assert done["spans"][1]["has_calc"] is True
    assert done["spans"][1]["passes"] is True

    # A viewer without access to the check's labels must not receive spans or pending counts.
    restricted_room = v.room(world["ada"], world["bo"], mode="on")
    sec_mid = v.answer(restricted_room, world["ada"], GOOD, label=world["free"])
    v.run("verify-new-answers", "verify-run")
    with v.db.tx() as conn:
        conn.execute(
            "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
            ([world["label"]], sec_mid),
        )
    bo_state = v.s.get(
        f"/v1/spaces/{restricted_room}/verification", params={"viewer": world["bo"], "message_ids": sec_mid}
    ).json()["messages"][sec_mid]
    assert bo_state["spans"] == []
    assert bo_state["pending"] == 0

    # A stale check (after answer text changed) must also return empty spans.
    with v.db.tx() as conn:
        conn.execute(
            "update message set body = %s where message_id = %s",
            (json.dumps({"text": "Completely changed answer 9.9x."}), mid),
        )
    stale_state = v.s.get(
        f"/v1/spaces/{room}/verification", params={"viewer": world["ada"], "message_ids": mid}
    ).json()["messages"][mid]
    assert stale_state["status"] == "stale"
    assert stale_state["spans"] == []
    assert stale_state["pending"] == 0
