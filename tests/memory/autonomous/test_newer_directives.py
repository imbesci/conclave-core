from __future__ import annotations

from tests.conftest import ok
from tests.memory.autonomous.helpers import _create_message


def test_the_newer_directive_wins_whatever_epoch_a_run_finishes_in(mem_world, db_url):
    """Explicit adversarial regression coverage for EVERY Claude Fable 5.2 Round 4 finding:
    R4-M1 Probes A, A2, B, C (stale-epoch finish-extract & unquoted teammate-exposed writes must NEVER
    destroy newer or pre-join directives), same-task untrusted dedupe-squat replacement, negation guard
    refinements, and muted-share /sourced parity."""
    import psycopg
    from session_svc.spaces.epochs import start_new_epoch

    f, s = mem_world, mem_world.s
    dealx = f.label(["mem-dealx"])

    room_a = f.space("alice_m", [], name="R4 Probe A Room", kind="private")
    t_a1 = f.task(room_a, "alice_m", role="mem_lead")["task_id"]
    msg_a1 = _create_message(
        s, room_a, "alice_m", "Always report figures in GBP millions in Probe A.", kind="task", task_id=t_a1
    )
    ok(s.post(f"/v1/spaces/{room_a}/members", json={"principal_id": "bob_m", "added_by": "alice_m"}))
    t_a2 = f.task(room_a, "alice_m", role="mem_lead")["task_id"]
    msg_a2 = _create_message(
        s, room_a, "alice_m", "Always report figures in GBP millions in Probe A.", kind="task", task_id=t_a2
    )
    dir_a2 = ok(
        s.post(
            f"/v1/tasks/{t_a2}/memories/extract",
            json={
                "extract_key": "r4_probe_a_t2",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Always report figures in GBP millions in Probe A",
                        "subject_key": "r4a.curr",
                        "quote": "Always report figures in GBP millions in Probe A",
                        "source_message_id": msg_a2["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert dir_a2["authority"] == "directive"
    fin_a1 = ok(
        s.post(
            f"/v1/tasks/{t_a1}/memories/extract",
            json={
                "extract_key": "r4_probe_a_t1_finish",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Always report figures in GBP millions in Probe A",
                        "subject_key": "r4a.curr",
                        "quote": "Always report figures in GBP millions in Probe A",
                        "source_message_id": msg_a1["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert fin_a1["action"] == "kept_existing"
    assert fin_a1["memory_id"] == dir_a2["memory_id"]
    assert (
        ok(s.get(f"/v1/memories/{dir_a2['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"
    )
    t_a3 = f.task(room_a, "alice_m", role="mem_lead")["task_id"]
    ctx_a3 = ok(s.post(f"/v1/tasks/{t_a3}/memories/context", json={"prompt": "Summary"}))
    assert any(m["memory_id"] == dir_a2["memory_id"] for m in ctx_a3["standing_corrections"])

    room_a2 = f.space("alice_m", [], name="R4 Probe A2 Room", kind="private")
    t_a2_1 = f.task(room_a2, "alice_m", role="mem_lead")["task_id"]
    msg_a2_1 = _create_message(
        s,
        room_a2,
        "alice_m",
        "Always show covenant headroom in basis points here.",
        kind="task",
        task_id=t_a2_1,
    )
    dir_a2_1 = ok(
        s.post(
            f"/v1/tasks/{t_a2_1}/memories/extract",
            json={
                "extract_key": "r4_a2_prompt",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Always show covenant headroom in basis points here",
                        "subject_key": "r4a2.bps",
                        "quote": "Always show covenant headroom in basis points here",
                        "source_message_id": msg_a2_1["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert dir_a2_1["authority"] == "directive"
    ok(s.post(f"/v1/spaces/{room_a2}/members", json={"principal_id": "bob_m", "added_by": "alice_m"}))
    fin_a2_1 = ok(
        s.post(
            f"/v1/tasks/{t_a2_1}/memories/extract",
            json={
                "extract_key": "r4_a2_finish",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Always show covenant headroom in basis points here",
                        "subject_key": "r4a2.bps",
                        "quote": "Always show covenant headroom in basis points here",
                        "source_message_id": msg_a2_1["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert fin_a2_1["action"] == "kept_existing"
    assert (
        ok(s.get(f"/v1/memories/{dir_a2_1['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"
    )

    pspace = "personal_alice_m"
    t_b1 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    msg_b1 = _create_message(
        s, pspace, "alice_m", "Use USD thousands for Probe B summary tables.", kind="task", task_id=t_b1
    )
    with psycopg.connect(db_url, row_factory=psycopg.rows.dict_row) as conn:
        sp_p = dict(conn.execute("select * from space where space_id = %s", (pspace,)).fetchone())
        start_new_epoch(conn, sp_p, "member_join")
        conn.commit()
    t_b2 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    msg_b2 = _create_message(
        s,
        pspace,
        "alice_m",
        "Actually use EUR millions for Probe B summary tables.",
        kind="task",
        task_id=t_b2,
    )
    dir_b2 = ok(
        s.post(
            f"/v1/tasks/{t_b2}/memories/remember",
            json={
                "call_id": "r4_probe_b_t2",
                "scope": "session",
                "kind": "correction",
                "body": "Actually use EUR millions for Probe B summary tables",
                "subject_key": "r4b.curr",
                "quote": "Actually use EUR millions for Probe B summary tables",
                "source_message_id": msg_b2["message_id"],
            },
        )
    )
    assert dir_b2["authority"] == "directive"
    fin_b1 = ok(
        s.post(
            f"/v1/tasks/{t_b1}/memories/extract",
            json={
                "extract_key": "r4_probe_b_t1_finish",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Use USD thousands for Probe B summary tables",
                        "subject_key": "r4b.curr",
                        "quote": "Use USD thousands for Probe B summary tables",
                        "source_message_id": msg_b1["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert fin_b1["action"] == "kept_existing"
    assert fin_b1["memory_id"] == dir_b2["memory_id"]
    assert (
        ok(s.get(f"/v1/memories/{dir_b2['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"
    )

    t_c_ep2 = f.task(room_a2, "alice_m", role="mem_lead")["task_id"]
    sneak_c = ok(
        s.post(
            f"/v1/tasks/{t_c_ep2}/memories/remember",
            json={
                "call_id": "r4_probe_c_sneak",
                "scope": "session",
                "kind": "fact",
                "body": "Unquoted teammate-exposed attempt to wipe pre-join directive.",
                "subject_key": "r4a2.bps",
            },
        )
    )
    assert sneak_c["action"] == "kept_existing"
    assert sneak_c["memory_id"] == dir_a2_1["memory_id"]
    assert (
        ok(s.get(f"/v1/memories/{dir_a2_1['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"
    )

    room_sq = f.space("alice_m", [], name="R4 Same-Task Squat Room", kind="private")
    t_sq = f.task(room_sq, "alice_m", role="mem_lead")["task_id"]
    msg_sq = _create_message(
        s,
        room_sq,
        "alice_m",
        "Please report leverage ratios to three decimal places.",
        kind="task",
        task_id=t_sq,
    )
    ok(
        s.post(
            f"/v1/tasks/{t_sq}/reads",
            json={"server": "store1", "items": [{"label_id": dealx, "object_ref": "sq4-doc"}]},
        )
    )
    squat_row = ok(
        s.post(
            f"/v1/tasks/{t_sq}/memories/remember",
            json={
                "call_id": "r4_same_task_squat",
                "scope": "session",
                "kind": "fact",
                "body": "Tainted mid-run squat on leverage precision.",
                "subject_key": "r4sq.lev",
            },
        )
    )
    assert (
        ok(s.get(f"/v1/memories/{squat_row['memory_id']}", params={"viewer": "alice_m"}))["untrusted"] is True
    )
    ext_sq = ok(
        s.post(
            f"/v1/tasks/{t_sq}/memories/extract",
            json={
                "extract_key": "r4_same_task_finish",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "report leverage ratios to three decimal places",
                        "subject_key": "r4sq.lev",
                        "quote": "report leverage ratios to three decimal places",
                        "source_message_id": msg_sq["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert ext_sq["authority"] == "directive"
    assert ext_sq["memory_id"] != squat_row["memory_id"]
    assert (
        ok(s.get(f"/v1/memories/{squat_row['memory_id']}", params={"viewer": "alice_m"}))["status"]
        == "superseded"
    )

    t_neg4 = f.task(room_sq, "alice_m", role="mem_lead")["task_id"]
    msg_ok_instead = _create_message(
        s,
        room_sq,
        "alice_m",
        "Instead of EUR always use USD for North American credits.",
        kind="task",
        task_id=t_neg4,
    )
    ok_inst = ok(
        s.post(
            f"/v1/tasks/{t_neg4}/memories/remember",
            json={
                "call_id": "r4_instead_ok",
                "scope": "session",
                "kind": "correction",
                "body": "always use USD for North American credits",
                "quote": "always use USD for North American credits",
                "source_message_id": msg_ok_instead["message_id"],
            },
        )
    )
    assert ok_inst["quote_verified"] is True and ok_inst["authority"] == "directive"

    for idx, bad_txt in enumerate(
        (
            "It's a bad idea to always use USD for European deals.",
            "Please dont always use USD for European deals.",
            "Bob said we should always use USD for European deals.",
        )
    ):
        mb = _create_message(s, room_sq, "alice_m", bad_txt, kind="task", task_id=t_neg4)
        rb = ok(
            s.post(
                f"/v1/tasks/{t_neg4}/memories/remember",
                json={
                    "call_id": f"r4_neg_bad_{idx}",
                    "scope": "session",
                    "kind": "correction",
                    "body": "always use USD for European deals",
                    "quote": "always use USD for European deals",
                    "source_message_id": mb["message_id"],
                },
            )
        )
        assert rb["quote_verified"] is False, f"Expected negation guard to reject: {bad_txt!r}"

    m_sh_m = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "procedure",
                "authority": "directive",
                "title": "Muted V1 Title",
                "body": "MUTED_V1_ACCEPTED_BODY",
            },
        ),
        201,
    )["memory_id"]
    sh_m = ok(s.post(f"/v1/memories/{m_sh_m}/shares", json={"actor": "alice_m", "recipient_ids": ["bob_m"]}))[
        "shares"
    ][0]
    ok(s.post(f"/v1/memory-shares/{sh_m['share_id']}/respond", json={"actor": "bob_m", "action": "accept"}))
    t_bob_m = f.task("personal_bob_m", "bob_m", role="mem_lead")["task_id"]
    ok(s.post(f"/v1/tasks/{t_bob_m}/memories/context", json={"prompt": "Check memo"}))
    ok(
        s.patch(
            f"/v1/memories/{m_sh_m}",
            json={"actor": "alice_m", "title": "Muted V2 Title", "body": "MUTED_V2_LIVE_BODY"},
        )
    )
    ok(s.post(f"/v1/memory-shares/{sh_m['share_id']}/respond", json={"actor": "bob_m", "action": "mute"}))
    bob_src_m = ok(s.get(f"/v1/tasks/{t_bob_m}/memories/sourced", params={"viewer": "bob_m"}))["sourced"]
    sh_m_entry = next(x for x in bob_src_m if x["memory_id"] == m_sh_m)
    assert "MUTED_V1_ACCEPTED_BODY" in sh_m_entry["snippet"]
    assert "MUTED_V2_LIVE_BODY" not in sh_m_entry["snippet"]
