from __future__ import annotations

import json

from tests.verification.helpers import GOOD, MIXED


def test_progressive_stage1_counts_and_all_claim_spans(v, world):
    """Space & message verification states expose all checked claim spans (passing + flagged)
    and surface Stage-1 deterministic rule progress while the checker agent is still running."""
    for _ in range(10):
        v.run("verify-new-answers", "verify-run")
        if not v.claim():
            break

    room = v.room(world["ada"], mode="on")
    mid = v.answer(room, world["ada"], MIXED)
    v.run("verify-new-answers", "verify-run")

    in_flight = v.space_state(room, mid).json()["messages"][mid]
    assert (
        in_flight["status"],
        in_flight["total"],
        in_flight["passed"],
        in_flight["pending"],
        in_flight["flagged"],
    ) == ("checking", 2, 1, 1, [])
    assert len(in_flight["spans"]) == 2
    assert (
        in_flight["spans"][0]["passes"],
        in_flight["spans"][0]["waiting"],
        in_flight["spans"][0]["method"],
    ) == (True, False, "rule")
    assert in_flight["spans"][1]["waiting"] is True

    v.agent(
        [
            {
                "n": 2,
                "verdict": "calculated",
                "reason": "14.6% is (4.1 - 3.5) / 4.1.",
                "calculations": [
                    {
                        "expression": "(cur - tgt) / cur * 100",
                        "inputs": [
                            {
                                "name": "cur",
                                "value": "4.1x",
                                "server": "docs",
                                "object_ref": "doc-review#0",
                                "quote": "taking net leverage to 4.1x",
                            },
                            {
                                "name": "tgt",
                                "value": "3.5x",
                                "server": "docs",
                                "object_ref": "doc-review#0",
                                "quote": "Management targets 3.5x",
                            },
                        ],
                    }
                ],
            }
        ]
    )
    v.run("launch-outcomes")

    done = v.space_state(room, mid).json()["messages"][mid]
    assert (done["status"], done["total"], done["passed"], done["pending"]) == ("done", 2, 2, 0)
    assert len(done["spans"]) == 2 and (
        done["spans"][1]["verdict"],
        done["spans"][1]["has_calc"],
        done["spans"][1]["passes"],
    ) == ("calculated", True, True)

    restricted_room = v.room(world["ada"], world["bo"], mode="on")
    sec_mid = v.answer(restricted_room, world["ada"], GOOD, label=world["free"])
    v.run("verify-new-answers", "verify-run")
    v.sql(
        "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
        [world["label"]],
        sec_mid,
    )
    bo_state = v.space_state(restricted_room, sec_mid, world["bo"]).json()["messages"][sec_mid]
    assert bo_state["spans"] == [] and bo_state["pending"] == 0

    v.sql(
        "update message set body = %s where message_id = %s",
        json.dumps({"text": "Completely changed answer 9.9x."}),
        mid,
    )
    stale_state = v.space_state(room, mid).json()["messages"][mid]
    assert (stale_state["status"], stale_state["spans"], stale_state["pending"]) == ("stale", [], 0)


def test_trivial_confirmation_skips_checker_and_large_unmatched_set_batches_parallel(v, world):
    """Short confirmations with no figures/dates/quotes skip checker runs; >8 unmatched claims fan out into bounded parallel batches."""
    for _ in range(10):
        v.run("verify-new-answers", "verify-run")
        if not v.s.post("/v1/launches/claim", json={"limit": 20}).json():
            break

    room = v.room(world["ada"], mode="on")

    t_diag = v.task(room, world["ada"])
    triv_mid = v.s.post(
        f"/v1/tasks/{t_diag}/deliver",
        json={"body": {"text": "Updated the System Architecture diagram with the new cache node."}},
    ).json()["message_id"]
    v.run("verify-new-answers", "verify-run")
    triv_state = v.state(triv_mid, world["ada"]).json()
    assert triv_state["status"] == "done"
    assert triv_state["total"] == 0
    assert v.s.post("/v1/launches/claim", json={"limit": 20}).json() == []

    unmatched_lines = "\n".join(
        f"- Derived scenario metric {i} reached {11.1 + i:.1f}%." for i in range(1, 11)
    )
    big_mid = v.answer(room, world["ada"], unmatched_lines)
    v.run("verify-new-answers", "verify-run")

    claimed = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    assert len(claimed) == 2
    for launch in claimed:
        assert launch["thinking_level"] == "low"
        assert launch["budget_ms"] == 90_000

    b1 = next(c for c in claimed if "metric 1 " in c["prompt"])
    b2 = next(c for c in claimed if "metric 9 " in c["prompt"])
    v.read(b1["task_id"], ref="doc-review#1")
    v.s.post(
        f"/v1/tasks/{b1['task_id']}/result",
        json={
            "result": {
                "claims": [{"n": i, "verdict": "not_supported", "reason": "Not in doc."} for i in range(1, 9)]
            }
        },
    ).raise_for_status()
    v.run("launch-outcomes")
    mid_state = v.state(big_mid, world["ada"]).json()
    assert mid_state["status"] == "checking"
    assert mid_state["pending"] == 2

    v.read(b2["task_id"], ref="doc-review#1")
    v.s.post(
        f"/v1/tasks/{b2['task_id']}/result",
        json={
            "result": {
                "claims": [
                    {"n": i, "verdict": "not_supported", "reason": "Not in doc."} for i in range(9, 11)
                ]
            }
        },
    ).raise_for_status()
    v.run("launch-outcomes")
    final_state = v.state(big_mid, world["ada"]).json()
    assert final_state["status"] == "done"
    assert final_state["pending"] == 0
    assert final_state["total"] == 10


def test_batch_ownership_and_partial_batch_failure(v, world):
    """Fable 5.2 audit regressions:
    - C5: required-mode rooms never take the trivial-confirmation skip on cited statements.
    - M-Core-2: a batch cannot overwrite claim numbers owned by a sibling batch.
    - M-Core-1: one failed/timed-out batch marks only its own claims unchecked without killing healthy siblings."""
    for _ in range(10):
        v.run("verify-new-answers", "verify-run")
        if not v.s.post("/v1/launches/claim", json={"limit": 20}).json():
            break

    req_room = v.room(world["ada"], mode="required")
    t_req = v.task(req_room, world["ada"])
    v.read(t_req, ref="doc-review#0")
    req_mid = v.s.post(
        f"/v1/tasks/{t_req}/deliver",
        json={"body": {"text": "Management confirmed everything is fine per `doc-review`."}},
    ).json()["message_id"]
    v.run("verify-new-answers", "verify-run")
    req_state = v.state(req_mid, world["ada"]).json()
    assert req_state["status"] == "checking" and req_state["total"] == 1
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(
            f"/v1/tasks/{c['task_id']}/result",
            json={"result": {"claims": [{"n": 1, "verdict": "not_supported", "reason": "No."}]}},
        )
    v.run("launch-outcomes")

    room = v.room(world["ada"], mode="on")
    unmatched_lines = "\n".join(
        f"- Derived scenario metric {i} reached {21.1 + i:.1f}%." for i in range(1, 11)
    )
    mid = v.answer(room, world["ada"], unmatched_lines)
    v.run("verify-new-answers", "verify-run")
    claimed = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    assert len(claimed) == 2
    b1 = next(c for c in claimed if "metric 1 " in c["prompt"])
    b2 = next(c for c in claimed if "metric 9 " in c["prompt"])

    v.read(b1["task_id"], ref="doc-review#1")
    v.s.post(
        f"/v1/tasks/{b1['task_id']}/result",
        json={
            "result": {
                "claims": [
                    *[{"n": i, "verdict": "not_supported", "reason": "Not found."} for i in range(1, 9)],
                    {"n": 9, "verdict": "not_supported", "reason": "Poisoned cross-batch verdict!"},
                ]
            }
        },
    ).raise_for_status()
    v.run("launch-outcomes")

    mid_state = v.state(mid, world["ada"]).json()
    assert mid_state["status"] == "checking"
    assert mid_state["pending"] == 2

    v.s.post(
        f"/v1/tasks/{b2['task_id']}/result",
        json={"error": "batch budget exceeded"},
    ).raise_for_status()
    v.run("launch-outcomes")
    done_state = v.state(mid, world["ada"]).json()
    assert done_state["status"] == "done"
    by_n = {c["n"]: c for c in done_state["claims"]}
    assert by_n[1]["verdict"] == "unsupported"
    assert by_n[9]["verdict"] == "unchecked"
    assert "Poisoned" not in (by_n[9].get("note") or "")
    assert by_n[10]["verdict"] == "unchecked"
    assert done_state["can_check"] is True
    retry_resp = v.s.post(f"/v1/messages/{mid}/verification", json={"principal_id": world["ada"]})
    assert retry_resp.status_code == 202, retry_resp.text
    v.run("verify-run")
    retried_launches = v.s.post("/v1/launches/claim", json={"limit": 20}).json()
    assert len(retried_launches) == 2

    q_mid = v.answer(room, world["ada"], "- Queued metric 1 reached 33.3%.")
    v.run("verify-new-answers", "verify-run")
    v.sql(
        "update content_check set created_at = now() - interval '7 minutes' where subject_kind = 'message' and subject_id = %s and current",
        q_mid,
    )
    assert v.tend(q_mid) == 60
    assert v.state(q_mid, world["ada"]).json()["status"] == "checking"
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"claims": []}})
    v.run("launch-outcomes")

    p_lines = "\n".join(f"- Part-claimed metric {i} reached {41.1 + i:.1f}%." for i in range(1, 11))
    p_mid = v.answer(room, world["ada"], p_lines)
    v.run("verify-new-answers", "verify-run")
    only_one = v.s.post("/v1/launches/claim", json={"limit": 1}).json()
    assert len(only_one) == 1
    b_first = only_one[0]
    first_ns = list(range(1, 9)) if "metric 1 " in b_first["prompt"] else list(range(9, 11))
    v.read(b_first["task_id"], ref="doc-review#1")
    v.s.post(
        f"/v1/tasks/{b_first['task_id']}/result",
        json={
            "result": {
                "claims": [{"n": i, "verdict": "not_supported", "reason": "Checked."} for i in first_ns]
            }
        },
    ).raise_for_status()
    v.run("launch-outcomes")
    v.sql(
        "update agent_launch set claimed_at = now() - interval '7 minutes' where task_id = %s",
        b_first["task_id"],
    )
    v.sql(
        "update agent_launch set created_at = now() - interval '7 minutes' where purpose_ref = (select check_id from content_check where subject_id = %s and current) and claimed_at is null",
        p_mid,
    )
    assert v.tend(p_mid) == 60
    still_checking = v.state(p_mid, world["ada"]).json()
    assert still_checking["status"] == "checking"
    v.sql(
        "update agent_launch set created_at = now() - interval '25 minutes' where purpose_ref = (select check_id from content_check where subject_id = %s and current) and claimed_at is null",
        p_mid,
    )
    assert v.tend(p_mid) is None
    partial_done = v.state(p_mid, world["ada"]).json()
    assert partial_done["status"] == "done"
    assert partial_done["can_check"] is True
    p_by_n = {c["n"]: c for c in partial_done["claims"]}
    assert p_by_n[first_ns[0]]["verdict"] == "unsupported"
    other_n = 9 if first_ns[0] == 1 else 1
    assert p_by_n[other_n]["verdict"] == "unchecked"

    old_mid = v.answer(room, world["ada"], "- Stale reclaimed metric 1 reached 55.5%.")
    v.run("verify-new-answers", "verify-run")
    old_claimed = v.s.post("/v1/launches/claim", json={"limit": 5}).json()
    assert len(old_claimed) == 1
    v.sql(
        "update content_check set created_at = now() - interval '35 minutes' where subject_kind = 'message' and subject_id = %s and current",
        old_mid,
    )
    assert v.tend(old_mid) is None
    assert v.state(old_mid, world["ada"]).json()["status"] == "failed"
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"claims": []}})
    v.run("launch-outcomes")
