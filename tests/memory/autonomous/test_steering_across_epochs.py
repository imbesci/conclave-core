from __future__ import annotations

from tests.conftest import ok
from tests.memory.autonomous.helpers import _create_message


def test_a_steer_replaces_directives_after_the_epoch_moves_on(mem_world, db_url):
    """Explicit adversarial regression coverage for EVERY Claude Fable 5.2 Round 5 finding:
    R5-M1 (3 variants: personal session mid-run entitlement rotation + session steer, personal-scope steer,
    and private room member_left mid-run + steer), plus non-blocking #1 (unreadable personal twin),
    #2 (first-person attribution phrasing), #3 (undoable cross-epoch replacement), and #4 (atomic deferred retires)."""
    import psycopg
    from session_svc.spaces.epochs import start_new_epoch

    f, s = mem_world, mem_world.s
    pspace = "personal_alice_m"
    dealx = f.label(["mem-dealx"])

    t_seed = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    msg_seed_s = _create_message(
        s, pspace, "alice_m", "Report R5 figures in USD millions.", kind="task", task_id=t_seed
    )
    orig_sess = ok(
        s.post(
            f"/v1/tasks/{t_seed}/memories/remember",
            json={
                "call_id": "r5_seed_sess",
                "scope": "session",
                "kind": "correction",
                "body": "Report R5 figures in USD millions",
                "subject_key": "r5.sess.curr",
                "quote": "Report R5 figures in USD millions",
                "source_message_id": msg_seed_s["message_id"],
            },
        )
    )
    orig_pers = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "preference",
                "authority": "directive",
                "title": "R5 Personal USD",
                "body": "Always use USD for R5 reports.",
                "subject_key": "r5.pers.curr",
            },
        ),
        201,
    )

    t_inflight = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    with psycopg.connect(db_url, row_factory=psycopg.rows.dict_row) as conn:
        sp_p = dict(conn.execute("select * from space where space_id = %s", (pspace,)).fetchone())
        start_new_epoch(conn, sp_p, "member_join")
        conn.commit()

    st_s = ok(
        s.post(
            f"/v1/tasks/{t_inflight}/steer:screen",
            json={
                "author": "alice_m",
                "text": "Switch to EUR millions for R5 figures.",
                "mode": "steer",
                "steer_id": "r5_st_sess",
            },
        )
    )
    res_s = ok(
        s.post(
            f"/v1/tasks/{t_inflight}/memories/extract",
            json={
                "extract_key": "r5_steer_sess",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Switch to EUR millions for R5 figures",
                        "subject_key": "r5.sess.curr",
                        "quote": "Switch to EUR millions for R5 figures",
                        "source_message_id": st_s["message_id"],
                        "source_steer_id": "r5_st_sess",
                    }
                ],
            },
        )
    )["saved"][0]
    assert res_s["action"] == "superseded" and res_s["memory_id"] != orig_sess["memory_id"]
    t_next_p = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    ctx_next_p = ok(s.post(f"/v1/tasks/{t_next_p}/memories/context", json={"prompt": "R5 figures"}))
    assert any(m["memory_id"] == res_s["memory_id"] for m in ctx_next_p["standing_corrections"])
    assert not any(m["memory_id"] == orig_sess["memory_id"] for m in ctx_next_p["standing_corrections"])

    st_p = ok(
        s.post(
            f"/v1/tasks/{t_inflight}/steer:screen",
            json={
                "author": "alice_m",
                "text": "From now on always use EUR for R5 reports.",
                "mode": "steer",
                "steer_id": "r5_st_pers",
            },
        )
    )
    res_p = ok(
        s.post(
            f"/v1/tasks/{t_inflight}/memories/extract",
            json={
                "extract_key": "r5_steer_pers",
                "items": [
                    {
                        "scope": "personal",
                        "kind": "preference",
                        "body": "From now on always use EUR for R5 reports",
                        "subject_key": "r5.pers.curr",
                        "quote": "From now on always use EUR for R5 reports",
                        "source_message_id": st_p["message_id"],
                        "source_steer_id": "r5_st_pers",
                        "explicit_permanent": True,
                    }
                ],
            },
        )
    )["saved"][0]
    assert res_p["action"] == "superseded" and res_p["memory_id"] != orig_pers["memory_id"]
    assert (
        ok(s.get(f"/v1/memories/{orig_pers['memory_id']}", params={"viewer": "alice_m"}))["status"]
        == "superseded"
    )

    room_ml = f.space("alice_m", ["bob_m"], name="R5 Member-Left Room", kind="private")
    t_ml_seed = f.task(room_ml, "alice_m", role="mem_lead")["task_id"]
    msg_ml_seed = _create_message(
        s, room_ml, "alice_m", "Report room figures in USD only.", kind="task", task_id=t_ml_seed
    )
    orig_ml = ok(
        s.post(
            f"/v1/tasks/{t_ml_seed}/memories/extract",
            json={
                "extract_key": "r5_ml_seed",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Report room figures in USD only",
                        "subject_key": "r5.ml.curr",
                        "quote": "Report room figures in USD only",
                        "source_message_id": msg_ml_seed["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    t_ml_run = f.task(room_ml, "alice_m", role="mem_lead")["task_id"]
    ok(s.delete(f"/v1/spaces/{room_ml}/members/bob_m", params={"actor": "alice_m"}))
    st_ml = ok(
        s.post(
            f"/v1/tasks/{t_ml_run}/steer:screen",
            json={
                "author": "alice_m",
                "text": "Actually report room figures in EUR only.",
                "mode": "steer",
                "steer_id": "r5_st_ml",
            },
        )
    )
    res_ml = ok(
        s.post(
            f"/v1/tasks/{t_ml_run}/memories/extract",
            json={
                "extract_key": "r5_ml_steer",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Actually report room figures in EUR only",
                        "subject_key": "r5.ml.curr",
                        "quote": "Actually report room figures in EUR only",
                        "source_message_id": st_ml["message_id"],
                        "source_steer_id": "r5_st_ml",
                    }
                ],
            },
        )
    )["saved"][0]
    assert res_ml["action"] == "superseded" and res_ml["memory_id"] != orig_ml["memory_id"]
    t_ml_next = f.task(room_ml, "alice_m", role="mem_lead")["task_id"]
    ctx_ml_next = ok(s.post(f"/v1/tasks/{t_ml_next}/memories/context", json={"prompt": "Room figures"}))
    assert any(m["memory_id"] == res_ml["memory_id"] for m in ctx_ml_next["standing_corrections"])

    m_lost = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "bob_m",
                "scope": "personal",
                "kind": "preference",
                "authority": "directive",
                "title": "Bob lost twin",
                "body": "Always format Bob tables in CHF millions.",
                "subject_key": "r5.bob.lost",
            },
        ),
        201,
    )
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("update memory set label_ids = %s where memory_id = %s", ([dealx], m_lost["memory_id"]))
    t_bob_rec = f.task("personal_bob_m", "bob_m", role="mem_lead")["task_id"]
    msg_bob_rec = _create_message(
        s,
        "personal_bob_m",
        "bob_m",
        "Always format Bob tables in CHF millions.",
        kind="task",
        task_id=t_bob_rec,
    )
    rec_bob = ok(
        s.post(
            f"/v1/tasks/{t_bob_rec}/memories/remember",
            json={
                "call_id": "r5_bob_recover",
                "scope": "personal",
                "kind": "preference",
                "body": "Always format Bob tables in CHF millions.",
                "subject_key": "r5.bob.newslot",
                "quote": "Always format Bob tables in CHF millions.",
                "source_message_id": msg_bob_rec["message_id"],
                "explicit_permanent": True,
            },
        )
    )
    assert rec_bob["memory_id"] != m_lost["memory_id"] and rec_bob["status"] == "active"

    solo_r5 = f.space("alice_m", [], name="R5 First-Person Room", kind="private")
    t_fp = f.task(solo_r5, "alice_m", role="mem_lead")["task_id"]
    for idx, txt in enumerate(
        (
            "I think you should always use basis points for credit spreads.",
            "I said always show adjusted leverage first in summaries.",
            "I thought I told you to always round margins to one decimal.",
        )
    ):
        q = txt.split("always ", 1)[1].rstrip(".")
        mf = _create_message(s, solo_r5, "alice_m", txt, kind="task", task_id=t_fp)
        rf = ok(
            s.post(
                f"/v1/tasks/{t_fp}/memories/remember",
                json={
                    "call_id": f"r5_fp_{idx}",
                    "scope": "session",
                    "kind": "correction",
                    "body": f"always {q}",
                    "quote": f"always {q}",
                    "source_message_id": mf["message_id"],
                },
            )
        )
        assert rf["quote_verified"] is True and rf["authority"] == "directive", (
            f"First-person rejected: {txt!r}"
        )

    room_u = f.space("alice_m", [], name="R5 Undo & Atomic Room", kind="private")
    t_u1 = f.task(room_u, "alice_m", role="mem_lead")["task_id"]
    msg_u1 = _create_message(
        s, room_u, "alice_m", "Always show cash conversion ratio here.", kind="task", task_id=t_u1
    )
    u1 = ok(
        s.post(
            f"/v1/tasks/{t_u1}/memories/remember",
            json={
                "call_id": "r5_u1",
                "scope": "session",
                "kind": "correction",
                "body": "Always show cash conversion ratio here",
                "subject_key": "r5.u.k1",
                "quote": "Always show cash conversion ratio here",
                "source_message_id": msg_u1["message_id"],
            },
        )
    )
    ok(s.post(f"/v1/spaces/{room_u}/members", json={"principal_id": "bob_m", "added_by": "alice_m"}))
    t_u2 = f.task(room_u, "alice_m", role="mem_lead")["task_id"]
    msg_u2 = _create_message(
        s, room_u, "alice_m", "Always show cash conversion ratio here.", kind="task", task_id=t_u2
    )
    u2_other = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "session",
                "space_id": room_u,
                "kind": "correction",
                "authority": "directive",
                "title": "Newer slot k2",
                "body": "Existing active rule in slot k2.",
                "subject_key": "r5.u.k2",
            },
        ),
        201,
    )
    kept_u = ok(
        s.post(
            f"/v1/tasks/{t_u2}/memories/extract",
            json={
                "extract_key": "r5_atomic_keep",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Always show cash conversion ratio here",
                        "subject_key": "r5.u.k2",
                        "quote": "Always show cash conversion ratio here",
                        "source_message_id": msg_u2["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert kept_u["action"] == "kept_existing" and kept_u["memory_id"] == u2_other["memory_id"]
    assert ok(s.get(f"/v1/memories/{u1['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active", (
        "Non-blocking #4: pre-join row must NOT be retired when subject-key slot returns kept_existing!"
    )

    u2_rep = ok(
        s.post(
            f"/v1/tasks/{t_u2}/memories/extract",
            json={
                "extract_key": "r5_cross_ep_undo",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "body": "Always show cash conversion ratio here",
                        "subject_key": "r5.u.k1",
                        "quote": "Always show cash conversion ratio here",
                        "source_message_id": msg_u2["message_id"],
                    }
                ],
            },
        )
    )["saved"][0]
    assert u2_rep["action"] == "superseded" and u2_rep["memory_id"] != u1["memory_id"]
    undo_u = ok(s.post(f"/v1/memories/{u2_rep['memory_id']}/undo", json={"actor": "alice_m"}))
    assert undo_u["restored_memory_id"] == u1["memory_id"]
    assert ok(s.get(f"/v1/memories/{u1['memory_id']}", params={"viewer": "alice_m"}))["status"] == "active"
