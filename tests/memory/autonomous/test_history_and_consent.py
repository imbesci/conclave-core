from __future__ import annotations

import hashlib

from tests.conftest import ok
from tests.memory.autonomous.helpers import _create_message


def test_steer_persistence_taint_inversion_and_history_protection(mem_world, db_url):
    """Phase 0: Steers persist as kind='steer', fix taint inversion, protect requester turns,
    and carry personal non-revocation epochs."""
    import psycopg

    f, s = mem_world, mem_world.s
    room = f.space("alice_m", ["bob_m"], name="Phase0 Shared Room", kind="private")

    t1 = f.task(room, "alice_m", role="mem_lead")["task_id"]

    st_own = ok(
        s.post(
            f"/v1/tasks/{t1}/steer:screen",
            json={
                "author": "alice_m",
                "text": "Stop using bullet points and show USD millions only.",
                "mode": "steer",
                "steer_id": "str_own_1",
            },
        )
    )
    assert st_own["untrusted"] is False
    assert st_own["message_id"]
    lset1 = ok(s.get(f"/v1/tasks/{t1}/label-set"))
    assert lset1["untrusted_data_read"] is False, "requester's own steer must not taint the run"

    feed = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": "alice_m"}))
    assert not any(m["message_id"] == st_own["message_id"] for m in feed)

    st_other = ok(
        s.post(
            f"/v1/tasks/{t1}/steer:screen",
            json={
                "author": "bob_m",
                "text": "Also include covenant notes.",
                "mode": "follow_up",
                "steer_id": "str_other_1",
            },
        )
    )
    assert st_other["untrusted"] is True
    lset2 = ok(s.get(f"/v1/tasks/{t1}/label-set"))
    assert lset2["untrusted_data_read"] is True, "other member's steer must mark run untrusted"

    ok(s.post(f"/v1/tasks/{t1}/deliver", json={"body": {"text": "A" * 5000}}))
    for i in range(6):
        _create_message(s, room, "bob_m", f"Verbose teammate chatter #{i} " + ("B" * 1600))

    t2 = f.task(room, "alice_m", role="mem_lead")["task_id"]
    hist = ok(s.get(f"/v1/tasks/{t2}/history"))
    steer_turns = [h for h in hist["turns"] if h.get("is_steer")]
    assert any(h.get("trusted_requester") is True and "USD millions" in h["text"] for h in steer_turns)
    assert any(not h.get("trusted_requester") and "covenant notes" in h["text"] for h in steer_turns)

    from session_svc.spaces.epochs import start_new_epoch

    pspace = "personal_alice_m"
    _create_message(s, pspace, "alice_m", "Before soft bump: keep decimals to 1 place.")
    with psycopg.connect(db_url, row_factory=psycopg.rows.dict_row) as conn:
        sp_row = dict(conn.execute("select * from space where space_id = %s", (pspace,)).fetchone())
        start_new_epoch(conn, sp_row, "member_join")
        conn.commit()

    tp1 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    phist1 = ok(s.get(f"/v1/tasks/{tp1}/history"))
    assert any("keep decimals to 1 place" in h["text"] for h in phist1["turns"])

    with psycopg.connect(db_url, row_factory=psycopg.rows.dict_row) as conn:
        sp_row2 = dict(conn.execute("select * from space where space_id = %s", (pspace,)).fetchone())
        start_new_epoch(conn, sp_row2, "revocation")
        conn.commit()

    tp2 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    phist2 = ok(s.get(f"/v1/tasks/{tp2}/history"))
    assert not any("keep decimals to 1 place" in h["text"] for h in phist2["turns"])


def test_audit_hashes_closed_rooms_and_preflight_parity(mem_world, db_url):
    """Locked Decisions #2 & #4: WORM audit redacts personal/session bodies (SHA-256 only) while
    retaining space/division bodies; personal memories survive room close; pre-flight matches
    runtime exactly with zero read_log writes; private_to_owner hides shared-room personal use
    from teammates across /sourced and /citations."""
    import psycopg

    f, s = mem_world, mem_world.s
    secret_personal_text = "Always compare against our internal private threshold 17.42%."
    personal = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "preference",
                "authority": "directive",
                "title": "Alice private threshold",
                "body": secret_personal_text,
                "keywords": ["threshold", "private-metric"],
                "shared_room_opt_in": False,
            },
        ),
        201,
    )
    mid_personal = personal["memory_id"]
    expected_sha = hashlib.sha256(f"Alice private threshold\n{secret_personal_text}".encode()).hexdigest()
    assert personal["body_sha256"] == expected_sha

    with psycopg.connect(db_url, autocommit=True) as conn:
        aud_rows = conn.execute(
            "select record from audit_event where stream = 'memory' and record_id = %s",
            (mid_personal,),
        ).fetchall()
    assert aud_rows, "expected WORM audit event for personal memory"
    for (payload,) in aud_rows:
        dump = str(payload)
        assert secret_personal_text not in dump, "WORM audit leaked personal memory body!"
        assert "Alice private threshold" not in dump, "WORM audit leaked personal memory title!"
        assert expected_sha in dump, "WORM audit must record body_sha256 for personal memory"

    room = f.space("alice_m", ["bob_m"], name="WORM & Privacy Room", kind="private")
    space_note = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "space",
                "space_id": room,
                "kind": "fact",
                "authority": "data",
                "title": "Room covenant note",
                "body": "Facility matures June 2029 with 3.5x net leverage cap.",
            },
        ),
        201,
    )
    with psycopg.connect(db_url, autocommit=True) as conn:
        sp_aud = conn.execute(
            "select record from audit_event where stream = 'memory' and record_id = %s",
            (space_note["memory_id"],),
        ).fetchall()
    assert any("Facility matures June 2029" in str(p) for (p,) in sp_aud)

    assert s.get(f"/v1/memories/{mid_personal}", params={"viewer": "admin_m"}).status_code == 404
    assert s.get(f"/v1/memories/{mid_personal}", params={"viewer": "bob_m"}).status_code == 404

    optin_mem = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "preference",
                "authority": "directive",
                "title": "Alice terse style",
                "body": "Lead with the one-sentence conclusion before tables.",
                "shared_room_opt_in": True,
            },
        ),
        201,
    )
    mid_optin = optin_mem["memory_id"]

    assert s.get(f"/v1/spaces/{room}/memories/eligible", params={"viewer": "alice_m"}).status_code == 405
    with psycopg.connect(db_url, autocommit=True) as conn:
        rl_before = conn.execute("select count(*) from read_log").fetchone()[0]
    pf_alice = ok(
        s.post(
            f"/v1/spaces/{room}/memories/eligible", json={"viewer": "alice_m", "prompt": "covenant leverage"}
        )
    )
    with psycopg.connect(db_url, autocommit=True) as conn:
        rl_after = conn.execute("select count(*) from read_log").fetchone()[0]
    assert rl_before == rl_after, "pre-flight inspector must write zero read_log rows"

    pf_alice_ids = {m["memory_id"] for m in pf_alice["always_active"] + pf_alice["available_to_recall"]}
    assert mid_optin in pf_alice_ids
    assert space_note["memory_id"] in pf_alice_ids
    assert mid_personal not in pf_alice_ids
    assert any(ex["memory_id"] == mid_personal for ex in pf_alice["exclusions"])

    pf_bob = ok(
        s.post(f"/v1/spaces/{room}/memories/eligible", json={"viewer": "bob_m", "prompt": "covenant"})
    )
    pf_bob_ids = {m["memory_id"] for m in pf_bob["always_active"] + pf_bob["available_to_recall"]}
    assert mid_optin not in pf_bob_ids and mid_personal not in pf_bob_ids
    assert not any(ex["memory_id"] in (mid_optin, mid_personal) for ex in pf_bob["exclusions"])

    t_alice = f.task(room, "alice_m", role="mem_lead")["task_id"]
    ctx = ok(s.post(f"/v1/tasks/{t_alice}/memories/context", json={"prompt": "Check covenant leverage"}))
    rt_ids = (
        {m["memory_id"] for m in ctx["standing_corrections"]}
        | {m["memory_id"] for m in ctx["active_directives"]}
        | {m["memory_id"] for m in ctx["recalled"]}
        | {m["memory_id"] for m in ctx["pinned_room_notes"]}
        | {m["memory_id"] for m in ctx["directory"]}
    )
    assert rt_ids == pf_alice_ids, f"pre-flight {pf_alice_ids} diverged from runtime {rt_ids}"

    ok(
        s.post(
            f"/v1/tasks/{t_alice}/deliver",
            json={"body": {"text": f"See [mem:{mid_optin}] and [mem:{space_note['memory_id']}]"}},
        )
    )
    src_alice = ok(s.get(f"/v1/tasks/{t_alice}/memories/sourced", params={"viewer": "alice_m"}))
    src_bob = ok(s.get(f"/v1/tasks/{t_alice}/memories/sourced", params={"viewer": "bob_m"}))
    assert any(x["memory_id"] == mid_optin for x in src_alice["sourced"])
    assert not any(x["memory_id"] == mid_optin for x in src_bob["sourced"]), (
        "teammate must not see owner's private_to_owner personal memory"
    )

    pub_sources = ok(s.get(f"/v1/tasks/{t_alice}/sources"))
    assert not any(x.get("object_ref") == mid_optin for x in pub_sources)
    assert (
        s.get(
            "/v1/citations",
            params={"server": "memory", "object_ref": mid_optin, "viewer": "bob_m", "task_id": t_alice},
        ).status_code
        == 404
    )
    assert (
        s.get(
            "/v1/citations",
            params={"server": "memory", "object_ref": mid_optin, "viewer": "alice_m", "task_id": t_alice},
        ).status_code
        == 200
    )

    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute(
            """insert into channel_binding (binding_id, provider, external_channel_id, external_channel_name, signing_secret, space_id, created_by, enabled)
               values ('cb_teams_mem_1', 'teams', 'teams-ch-mem-1', 'Teams Mem Test', 'test-secret', %s, 'alice_m', true)
               on conflict (binding_id) do update set enabled = true""",
            (room,),
        )
    try:
        pf_teams = ok(s.post(f"/v1/spaces/{room}/memories/eligible", json={"viewer": "alice_m"}))
        assert pf_teams["teams_bridged"] is True
        teams_ids = {m["memory_id"] for m in pf_teams["always_active"] + pf_teams["available_to_recall"]}
        assert mid_optin not in teams_ids, "Teams-bridged rooms must suppress personal memories"
    finally:
        with psycopg.connect(db_url, autocommit=True) as conn:
            conn.execute("delete from channel_binding where binding_id = 'cb_teams_mem_1'")

    patched = ok(
        s.patch(
            f"/v1/memories/{mid_personal}",
            json={"actor": "alice_m", "body": "Updated threshold 18.0%.", "change_note": "refine"},
        )
    )
    assert patched["version"] == 2
    assert ok(s.delete(f"/v1/memories/{mid_personal}", params={"actor": "alice_m"}))["deleted"] is True
