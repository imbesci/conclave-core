from __future__ import annotations

from tests.conftest import ok
from tests.memory.autonomous.helpers import _create_message


def test_what_a_person_undid_is_not_brought_back_when_the_run_ends(mem_world):
    """Explicit adversarial regression coverage for Claude Fable 5.2 Round 6 findings:
    R6-M1 (4 finish-pass repros: mid-run Undo, mid-run Delete, Undo of steer supersede, subject-key drift,
    plus fallback ingestion when no earlier pass ran), R6-L1 (first-person wrapper over third-party attribution),
    and R6-L4 (undoing middle of supersede chain returns 200 without 500 UniqueViolation)."""
    f, s = mem_world, mem_world.s
    pspace = "personal_alice_m"
    solo = f.space("alice_m", [], name="R6 Solo Room", kind="private")

    t1 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    msg1 = _create_message(
        s, pspace, "alice_m", "From now on always display R6-1 in JPY.", kind="task", task_id=t1
    )
    p1 = ok(
        s.post(
            f"/v1/tasks/{t1}/memories/extract",
            json={
                "extract_key": f"prompt:{t1}",
                "items": [
                    {
                        "scope": "personal",
                        "kind": "preference",
                        "body": "From now on always display R6-1 in JPY",
                        "subject_key": "r6.m1.undo",
                        "quote": "From now on always display R6-1 in JPY",
                        "source_message_id": msg1["message_id"],
                        "explicit_permanent": True,
                    }
                ],
            },
        )
    )["saved"][0]
    ok(s.post(f"/v1/memories/{p1['memory_id']}/undo", json={"actor": "alice_m"}))
    fin1 = ok(
        s.post(
            f"/v1/tasks/{t1}/memories/extract",
            json={
                "extract_key": f"finish:{t1}",
                "items": [
                    {
                        "scope": "personal",
                        "kind": "preference",
                        "body": "From now on always display R6-1 in JPY",
                        "subject_key": "r6.m1.undo",
                        "quote": "From now on always display R6-1 in JPY",
                        "source_message_id": msg1["message_id"],
                        "explicit_permanent": True,
                    }
                ],
            },
        )
    )
    assert fin1["saved"] == [] and fin1["skipped"] == 1
    assert ok(s.get(f"/v1/memories/{p1['memory_id']}", params={"viewer": "alice_m"}))["status"] == "removed"

    t2 = f.task(solo, "alice_m", role="mem_lead")["task_id"]
    msg2 = _create_message(
        s, solo, "alice_m", "Keep R6-2 session tables strictly under 5 rows.", kind="task", task_id=t2
    )
    p2 = ok(
        s.post(
            f"/v1/tasks/{t2}/memories/extract",
            json={
                "extract_key": f"prompt:{t2}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Keep R6-2 session tables strictly under 5 rows",
                        "subject_key": "r6.m1.del",
                        "quote": "Keep R6-2 session tables strictly under 5 rows",
                        "source_message_id": msg2["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    ok(s.delete(f"/v1/memories/{p2['memory_id']}", params={"actor": "alice_m"}))
    fin2 = ok(
        s.post(
            f"/v1/tasks/{t2}/memories/extract",
            json={
                "extract_key": f"finish:{t2}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Keep R6-2 session tables strictly under 5 rows",
                        "subject_key": "r6.m1.del",
                        "quote": "Keep R6-2 session tables strictly under 5 rows",
                        "source_message_id": msg2["message_id"],
                    }
                ],
            },
        )
    )
    assert fin2["saved"] == [] and fin2["skipped"] == 1

    t3 = f.task(solo, "alice_m", role="mem_lead")["task_id"]
    msg3 = _create_message(s, solo, "alice_m", "Report R6-3 numbers in USD only.", kind="task", task_id=t3)
    p3 = ok(
        s.post(
            f"/v1/tasks/{t3}/memories/extract",
            json={
                "extract_key": f"prompt:{t3}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Report R6-3 numbers in USD only",
                        "subject_key": "r6.m1.curr",
                        "quote": "Report R6-3 numbers in USD only",
                        "source_message_id": msg3["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    st3 = ok(
        s.post(
            f"/v1/tasks/{t3}/steer:screen",
            json={
                "author": "alice_m",
                "text": "Switch R6-3 numbers to EUR only.",
                "mode": "steer",
                "steer_id": "r6_st3",
            },
        )
    )
    s3 = ok(
        s.post(
            f"/v1/tasks/{t3}/memories/extract",
            json={
                "extract_key": "steer:r6_st3",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Switch R6-3 numbers to EUR only",
                        "subject_key": "r6.m1.curr",
                        "quote": "Switch R6-3 numbers to EUR only",
                        "source_message_id": st3["message_id"],
                        "source_steer_id": "r6_st3",
                    }
                ],
            },
        )
    )["saved"][0]
    assert s3["action"] == "superseded"
    undo3 = ok(s.post(f"/v1/memories/{s3['memory_id']}/undo", json={"actor": "alice_m"}))
    assert undo3["restored_memory_id"] == p3["memory_id"]
    fin3 = ok(
        s.post(
            f"/v1/tasks/{t3}/memories/extract",
            json={
                "extract_key": f"finish:{t3}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Report R6-3 numbers in USD only",
                        "subject_key": "r6.m1.drifted_key",
                        "quote": "Report R6-3 numbers in USD only",
                        "source_message_id": msg3["message_id"],
                    },
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Switch R6-3 numbers to EUR only",
                        "subject_key": "r6.m1.curr",
                        "quote": "Switch R6-3 numbers to EUR only",
                        "source_message_id": st3["message_id"],
                        "source_steer_id": "r6_st3",
                    },
                ],
            },
        )
    )
    assert fin3["saved"] == [] and fin3["skipped"] == 2
    assert ok(s.get(f"/v1/memories/{p3['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"

    t4 = f.task(solo, "alice_m", role="mem_lead")["task_id"]
    msg4 = _create_message(
        s, solo, "alice_m", "Include cash yield column for R6-4 tables.", kind="task", task_id=t4
    )
    fin4 = ok(
        s.post(
            f"/v1/tasks/{t4}/memories/extract",
            json={
                "extract_key": f"finish:{t4}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Include cash yield column for R6-4 tables",
                        "subject_key": "r6.m1.fallback",
                        "quote": "Include cash yield column for R6-4 tables",
                        "source_message_id": msg4["message_id"],
                    }
                ],
            },
        )
    )
    assert len(fin4["saved"]) == 1 and fin4["saved"][0]["authority"] == "directive"

    for idx, wrapped in enumerate(
        (
            "I think Bob said we should always use CAD for European bonds.",
            "I think the memo says always use CAD for European bonds.",
        )
    ):
        mw = _create_message(s, solo, "alice_m", wrapped, kind="task", task_id=t4)
        rw = ok(
            s.post(
                f"/v1/tasks/{t4}/memories/remember",
                json={
                    "call_id": f"r6_l1_{idx}",
                    "scope": "session",
                    "kind": "correction",
                    "body": "always use CAD for European bonds",
                    "quote": "always use CAD for European bonds",
                    "source_message_id": mw["message_id"],
                },
            )
        )
        assert rw["quote_verified"] is False, (
            f"R6-L1 failed to reject wrapped third-party attribution: {wrapped!r}"
        )

    m_c1 = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "preference",
                "authority": "directive",
                "title": "Chain 1",
                "body": "Chain v1 rule.",
                "subject_key": "r6.l4.chain",
            },
        ),
        201,
    )
    t_ch2 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    msg_ch2 = _create_message(
        s, pspace, "alice_m", "From now on always follow Chain v2 rule.", kind="task", task_id=t_ch2
    )
    m_c2 = ok(
        s.post(
            f"/v1/tasks/{t_ch2}/memories/remember",
            json={
                "call_id": "r6_ch2",
                "scope": "personal",
                "kind": "preference",
                "body": "From now on always follow Chain v2 rule",
                "subject_key": "r6.l4.chain",
                "quote": "From now on always follow Chain v2 rule",
                "source_message_id": msg_ch2["message_id"],
                "explicit_permanent": True,
            },
        )
    )
    t_ch3 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    msg_ch3 = _create_message(
        s, pspace, "alice_m", "From now on always follow Chain v3 rule.", kind="task", task_id=t_ch3
    )
    m_c3 = ok(
        s.post(
            f"/v1/tasks/{t_ch3}/memories/remember",
            json={
                "call_id": "r6_ch3",
                "scope": "personal",
                "kind": "preference",
                "body": "From now on always follow Chain v3 rule",
                "subject_key": "r6.l4.chain",
                "quote": "From now on always follow Chain v3 rule",
                "source_message_id": msg_ch3["message_id"],
                "explicit_permanent": True,
            },
        )
    )
    assert m_c2["superseded_memory_id"] == m_c1["memory_id"]
    assert m_c3["superseded_memory_id"] == m_c2["memory_id"]
    undo_mid = ok(s.post(f"/v1/memories/{m_c2['memory_id']}/undo", json={"actor": "alice_m"}))
    assert undo_mid["undone"] is True and undo_mid["restored_memory_id"] is None
    assert undo_mid.get("restore_skipped_conflict") is True
    assert ok(s.get(f"/v1/memories/{m_c3['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"
