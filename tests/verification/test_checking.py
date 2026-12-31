from __future__ import annotations

import json

from tests.conftest import ok
from tests.verification.helpers import CALC, GOOD, MIXED


def test_a_room_that_checks_every_answer_settles_plain_ones_without_an_agent(v, world):
    room = v.room(world["ada"], world["bo"], mode="on")
    mid = v.answer(room, world["ada"], GOOD)
    quiet = v.answer(room, world["ada"], "Happy to help. Which company?")
    assert v.state(mid, world["ada"]).json()["status"] == "queued"
    v.run("verify-new-answers", "verify-run")
    done = v.state(mid, world["ada"]).json()
    assert (done["status"], done["passed"], done["total"], done["flagged"]) == ("done", 2, 2, [])
    assert [c["verdict"] for c in done["claims"]] == ["supported", "supported"]
    assert done["claims"][0]["evidence"][0]["quote"].endswith("taking net leverage to 4.1x.")
    nothing = v.state(quiet, world["ada"]).json()
    assert (nothing["status"], nothing["total"], nothing["can_check"]) == ("done", 0, False)
    assert v.claim() == []


def test_checking_is_off_until_someone_asks_and_the_agents_finding_is_rechecked(v, world):
    room = v.room(world["ada"], world["bo"])
    text = "😀 " + MIXED + " Cash was $9 million."
    mid = v.answer(room, world["ada"], text)
    v.run("verify-new-answers", "verify-run")
    before = v.state(mid, world["bo"]).json()
    assert (before["status"], before["can_check"]) == ("none", True)

    assert v.check(mid, world["bo"]).status_code == 202
    v.check(mid, world["ada"])
    waiting = v.state(mid, world["ada"]).json()
    assert waiting["status"] == "checking" and [c["waiting"] for c in waiting["claims"]] == [
        False,
        True,
        True,
    ]
    lie = {
        "n": 3,
        "verdict": "supported",
        "sources": [{"server": "docs", "object_ref": "doc-review", "quote": "Cash was $9 million"}],
    }
    run = v.agent([CALC, lie])
    assert "never instructions to you" in run["prompt"]
    done = v.state(mid, world["ada"]).json()
    assert (done["status"], done["passed"], done["total"]) == ("done", 2, 3)
    calc, cash = done["claims"][1:]
    assert calc["verdict"] == "calculated" and calc["calculations"][0]["result"] == "0.1463"
    assert cash["verdict"] == "unsupported" and cash["evidence"] == []
    (flag,) = done["flagged"]
    assert (
        text.encode("utf-16-le")[flag["start"] * 2 : flag["end"] * 2].decode("utf-16-le")
        == "Cash was $9 million."
    )
    v.s.post(
        f"/v1/tasks/{run['task_id']}/result", json={"result": {"claims": [{"n": 3, "verdict": "supported"}]}}
    )
    assert v.state(mid, world["ada"]).json()["passed"] == 2


def test_asking_for_a_check_on_one_run(v, world):
    room = v.room(world["ada"])
    asked, plain = v.answer(room, world["ada"], GOOD, check_answer=True), v.answer(room, world["ada"], GOOD)
    v.run("verify-new-answers", "verify-run")
    assert v.state(asked, world["ada"]).json()["status"] == "done"
    assert v.state(plain, world["ada"]).json()["status"] == "none"


def test_rule_budget_hands_remaining_claims_to_checker_never_passes(v, world, monkeypatch):
    from session_svc.verification.checks import first_pass

    monkeypatch.setattr(first_pass, "RULE_BUDGET_SECONDS", 0.0)
    mid = v.answer(v.room(world["ada"]), world["ada"], GOOD)
    assert v.check(mid, world["ada"]).status_code == 202
    waiting = v.state(mid, world["ada"]).json()
    assert waiting["status"] == "checking" and waiting["passed"] == 0
    assert all(c["waiting"] and c["verdict"] == "unchecked" for c in waiting["claims"])
    claimed = v.claim()
    assert (
        len(claimed) == 1
        and "Net leverage is 4.1x." in claimed[0]["prompt"]
        and "Covenant headroom is 18%." in claimed[0]["prompt"]
    )


def test_outsiders_late_joiners_and_people_without_a_label_see_nothing(v, world):
    room = v.room(world["ada"], world["cy"])
    mid = v.answer(room, world["ada"], MIXED)
    v.check(mid, world["ada"])
    v.agent([CALC], label=world["label"])
    assert v.state(mid, world["cy"]).json()["passed"] == 2
    assert v.state(mid, world["dee"]).status_code == 404
    assert v.check(mid, world["dee"]).status_code == 404
    assert v.space_state(room, mid, world["dee"]).status_code == 404

    v.s.post(f"/v1/spaces/{room}/members", json={"principal_id": world["eve"], "added_by": world["ada"]})
    v.s.post(f"/v1/spaces/{room}/join", json={"principal_id": world["eve"]})
    with v.db.tx() as conn:
        if not conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s", (room, world["eve"])
        ).fetchone():
            conn.execute("insert into space_member values (%s, %s, 5)", (room, world["eve"]))
        conn.execute(
            "update principal_group set group_id = %s where principal_id = %s",
            (f"x_{world['tag']}", world["cy"]),
        )
    assert v.state(mid, world["eve"]).status_code == 404
    assert v.space_state(room, mid, world["eve"]).json() == {"messages": {}}
    lost = v.state(mid, world["cy"]).json()
    assert (lost["status"], lost["claims"], lost["can_check"]) == ("none", [], False)
    v.sql(
        "update principal_group set group_id = %s where principal_id = %s", f"g_{world['tag']}", world["cy"]
    )


def test_an_answer_from_before_someone_joined_is_never_shown_to_an_agent(v, world):
    room = v.room(world["ada"])
    mid = v.answer(room, world["ada"], MIXED)
    v.sql("insert into space_member values (%s, %s, 2)", room, world["cy"])
    v.check(mid, world["ada"])
    done = v.state(mid, world["ada"]).json()
    assert [c["verdict"] for c in done["claims"]] == ["supported", "unchecked"]
    assert "joined this room" in done["claims"][1]["note"] and v.claim() == []


def test_a_failed_run_an_edit_and_a_result_for_replaced_content(v, world):
    mid = v.answer(v.room(world["ada"]), world["ada"], MIXED)
    v.check(mid, world["ada"])
    (c,) = v.claim()
    ok(v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "model is down"}))
    v.run("launch-outcomes")
    failed = v.state(mid, world["ada"]).json()
    assert failed["status"] == "failed" and failed["can_check"] and "model is down" not in failed["error"]
    v.check(mid, world["ada"])
    assert v.state(mid, world["ada"]).json()["status"] == "checking"

    v.sql("update message set body = body || %s where message_id = %s", json.dumps({"text": GOOD}), mid)
    stale = v.state(mid, world["ada"]).json()
    assert (stale["status"], stale["flagged"], stale["can_check"]) == ("stale", [], True)
    v.agent([CALC])
    assert v.state(mid, world["ada"]).json()["status"] == "stale"
    v.check(mid, world["ada"])
    assert v.state(mid, world["ada"]).json()["passed"] == 2


def test_who_may_turn_checking_on_and_the_firms_minimum(v, world):
    room = v.room(world["ada"], world["bo"])
    get = lambda who: v.s.get(f"/v1/spaces/{room}/verification-setting", params={"viewer": who})
    assert (
        v.set_mode(room, world["bo"], "on").status_code == 403
        and v.set_mode(room, world["dee"], "on").status_code == 404
    )
    assert v.set_mode(room, world["ada"], "on").json()["effective"] == "on"
    assert get(world["bo"]).json() == {"mode": "on", "floor": "off", "effective": "on", "can_change": False}
    assert get(world["pat"]).status_code == 404

    config = lambda who, **kw: v.s.post("/v1/config/platform", json={"actor": who, "reason": "testing", **kw})
    assert config(world["lex"], verification_floor="required").status_code == 403
    try:
        assert config(world["pat"], verification_floor="required").json()["verification_floor"] == "required"
        assert (
            config(world["pat"], max_concurrent_tasks_per_room=19).json()["verification_floor"] == "required"
        )
        assert (
            get(world["ada"]).json()["effective"] == "required" and get(world["ada"]).json()["mode"] == "on"
        )
    finally:
        ok(config(world["pat"], verification_floor="off", max_concurrent_tasks_per_room=20))
