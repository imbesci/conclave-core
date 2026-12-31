from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.conftest import ok


def test_sharing_reacceptance_second_approver_division_publish_and_hygiene(mem_world, db_url):
    """Phase 4: Live version-pinned memory sharing + re-acceptance + live label revocation;
    4-eyes shared-room directive upgrade; division publication refusing labelled/untrusted/DLP,
    SoD, Scope x Room intersection in private rooms; retroactive file reclassification; hygiene."""
    import psycopg

    f, s = mem_world, mem_world.s
    dealx = f.label(["mem-dealx"])

    m_share = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "procedure",
                "authority": "directive",
                "title": "Credit memo checklist",
                "body": "v1: Always check LTM EBITDA bridge and liquidity runway.",
            },
        ),
        201,
    )
    mid_s = m_share["memory_id"]
    sh_res = ok(
        s.post(
            f"/v1/memories/{mid_s}/shares",
            json={"actor": "alice_m", "recipient_ids": ["bob_m"], "note": "Useful checklist"},
        )
    )
    share_id = sh_res["shares"][0]["share_id"]

    inbox_bob = ok(s.get("/v1/inbox", params={"principal_id": "bob_m"}))
    assert any(x["share_id"] == share_id for x in inbox_bob["memory_shares_pending"])
    acc = ok(s.post(f"/v1/memory-shares/{share_id}/respond", json={"actor": "bob_m", "action": "accept"}))
    assert acc["status"] == "accepted" and acc["accepted_version"] == 1

    ok(
        s.patch(
            f"/v1/memories/{mid_s}",
            json={
                "actor": "alice_m",
                "body": "v2: Check LTM EBITDA bridge, liquidity runway, AND PIK toggles.",
            },
        )
    )
    t_bob = f.task("personal_bob_m", "bob_m", role="mem_lead")["task_id"]
    ctx_bob_v1 = ok(s.post(f"/v1/tasks/{t_bob}/memories/context", json={"prompt": "Write credit memo"}))
    bob_shared = [m for m in ctx_bob_v1["active_directives"] if m["memory_id"] == mid_s]
    assert bob_shared and "v1:" in bob_shared[0]["body"] and "PIK toggles" not in bob_shared[0]["body"]

    inbox_bob2 = ok(s.get("/v1/inbox", params={"principal_id": "bob_m"}))
    assert any(
        x["share_id"] == share_id and x["needs_reacceptance"] for x in inbox_bob2["memory_shares_pending"]
    )
    ok(s.post(f"/v1/memory-shares/{share_id}/respond", json={"actor": "bob_m", "action": "reaccept"}))
    ctx_bob_v2 = ok(s.post(f"/v1/tasks/{t_bob}/memories/context", json={"prompt": "Write credit memo"}))
    bob_shared2 = [m for m in ctx_bob_v2["active_directives"] if m["memory_id"] == mid_s]
    assert bob_shared2 and "PIK toggles" in bob_shared2[0]["body"]

    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("update memory set label_ids = %s where memory_id = %s", ([dealx], mid_s))
    pf_bob_rev = ok(s.post("/v1/spaces/personal_bob_m/memories/eligible", json={"viewer": "bob_m"}))
    assert not any(
        m["memory_id"] == mid_s for m in pf_bob_rev["always_active"] + pf_bob_rev["available_to_recall"]
    )

    shared_room = f.space("alice_m", ["bob_m"], name="4-Eyes Room", kind="private")
    r_note = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "space",
                "space_id": shared_room,
                "kind": "procedure",
                "authority": "data",
                "title": "Shared desk rounding",
                "body": "Round all spreads to nearest integer bps.",
            },
        ),
        201,
    )
    assert (
        s.patch(
            f"/v1/memories/{r_note['memory_id']}",
            json={"actor": "alice_m", "authority": "directive"},
        ).status_code
        == 409
    )
    up_res = ok(
        s.post(
            f"/v1/memories/{r_note['memory_id']}/publish",
            json={
                "actor": "alice_m",
                "request_kind": "upgrade_room_directive",
                "rationale": "Standardize desk",
            },
        )
    )
    assert up_res["applied_directly"] is False
    up_req = up_res["request"]
    assert (
        s.post(
            f"/v1/memory-change-requests/{up_req['request_id']}/decide",
            json={"actor": "alice_m", "allow": True, "reviewed_sha256": up_req["snapshot_sha256"]},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/memory-change-requests/{up_req['request_id']}/decide",
            json={"actor": "bob_m", "allow": True, "reviewed_sha256": "0" * 64},
        ).status_code
        == 400
    )
    dec_up = ok(
        s.post(
            f"/v1/memory-change-requests/{up_req['request_id']}/decide",
            json={"actor": "bob_m", "allow": True, "reviewed_sha256": up_req["snapshot_sha256"]},
        )
    )
    assert dec_up["status"] == "applied"
    assert (
        ok(s.get(f"/v1/memories/{r_note['memory_id']}", params={"viewer": "bob_m"}))["authority"]
        == "directive"
    )

    assert (
        s.post(
            f"/v1/memories/{mid_s}/publish",
            json={
                "actor": "alice_m",
                "request_kind": "publish_division",
                "target_division_id": "div_mcredit",
                "target_authority": "directive",
            },
        ).status_code
        == 403
    )

    m_div_src = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "procedure",
                "authority": "directive",
                "title": "Credit Desk Margin Convention",
                "body": "Always show both unadjusted and adjusted EBITDA margins.",
            },
        ),
        201,
    )
    pub_res = ok(
        s.post(
            f"/v1/memories/{m_div_src['memory_id']}/publish",
            json={
                "actor": "alice_m",
                "request_kind": "publish_division",
                "target_division_id": "div_mcredit",
                "target_authority": "directive",
                "rationale": "Firmwide credit standard",
            },
        )
    )
    pub_req = pub_res["request"]
    assert pub_req["status"] == "pending"
    assert (
        s.post(
            f"/v1/memory-change-requests/{pub_req['request_id']}/decide",
            json={"actor": "bob_m", "allow": True, "reviewed_sha256": pub_req["snapshot_sha256"]},
        ).status_code
        == 403
    )
    dec_pub = ok(
        s.post(
            f"/v1/memory-change-requests/{pub_req['request_id']}/decide",
            json={"actor": "admin_m", "allow": True, "reviewed_sha256": pub_req["snapshot_sha256"]},
        )
    )
    assert dec_pub["status"] == "applied"
    div_mem_id = dec_pub["applied_memory_id"]

    pf_bob_pers = ok(s.post("/v1/spaces/personal_bob_m/memories/eligible", json={"viewer": "bob_m"}))
    assert any(m["memory_id"] == div_mem_id for m in pf_bob_pers["always_active"])
    pf_cara_pers = ok(s.post("/v1/spaces/personal_cara_m/memories/eligible", json={"viewer": "cara_m"}))
    assert not any(
        m["memory_id"] == div_mem_id
        for m in pf_cara_pers["always_active"] + pf_cara_pers["available_to_recall"]
    )
    pf_ab = ok(s.post(f"/v1/spaces/{shared_room}/memories/eligible", json={"viewer": "alice_m"}))
    assert any(m["memory_id"] == div_mem_id for m in pf_ab["always_active"])
    cross_room = f.space("alice_m", ["cara_m"], name="Cross-Div Private Room", kind="private")
    pf_cross = ok(s.post(f"/v1/spaces/{cross_room}/memories/eligible", json={"viewer": "alice_m"}))
    assert not any(
        m["memory_id"] == div_mem_id for m in pf_cross["always_active"] + pf_cross["available_to_recall"]
    )

    pub_res2 = ok(
        s.post(
            f"/v1/memories/{m_div_src['memory_id']}/publish",
            json={
                "actor": "alice_m",
                "request_kind": "publish_division",
                "target_division_id": "div_mcredit",
                "target_authority": "data",
            },
        )
    )
    rid2 = pub_res2["request"]["request_id"]
    ok(
        s.post(
            f"/v1/memory-change-requests/{rid2}/decide",
            json={"actor": "admin_m", "allow": False, "reason": "Duplicate"},
        )
    )
    with psycopg.connect(db_url, autocommit=True) as conn:
        snap_body = conn.execute(
            "select snapshot_body from memory_change_request where request_id = %s", (rid2,)
        ).fetchone()[0]
    assert snap_body == "", "declined request snapshot body must be redacted"

    from session_svc.governance.content_guard.reclassifying import reclassify_artifact_content

    ok(
        s.post(
            "/v1/groups",
            json={
                "group_id": "mem-dealx",
                "display_name": "DealX",
                "allow_release": False,
                "dlp_patterns": ["SECRET_DEALX_CODENAME"],
            },
        )
    )
    art_resp = ok(
        s.post(
            "/v1/spaces/personal_alice_m/uploads",
            json={
                "uploaded_by": "alice_m",
                "uri": "file:///tmp/reclass_memo.pdf",
                "name": "reclass_memo.pdf",
                "kind": "pdf",
                "size_bytes": 512,
                "chunks": [{"ord": 0, "page": 1, "heading": "Intro", "text": "Plain text before reclass."}],
            },
        ),
        (200, 201),
    )
    art_id = art_resp["artifact_id"]
    t_rc = f.task("personal_alice_m", "alice_m", role="mem_lead")["task_id"]
    ok(
        s.post(
            f"/v1/tasks/{t_rc}/reads",
            json={"server": "room_files", "items": [{"label_id": None, "object_ref": art_id}]},
        )
    )
    m_rc = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "preference",
                "authority": "directive",
                "title": "Derived opt-in note",
                "body": "Keep memo framing concise.",
                "shared_room_opt_in": True,
            },
        ),
        201,
    )
    with psycopg.connect(db_url, row_factory=psycopg.rows.dict_row) as conn:
        conn.execute(
            """insert into memory_evidence (evidence_id, memory_id, kind, task_id, artifact_id, quote)
               values ('ev_rc_1', %s, 'agent_note', %s, %s, 'derived from memo')""",
            (m_rc["memory_id"], t_rc, art_id),
        )
        art_row = dict(conn.execute("select * from artifact where artifact_id = %s", (art_id,)).fetchone())
        reclassify_artifact_content(
            conn, art_row, texts=["Later OCR revealed SECRET_DEALX_CODENAME details."]
        )
        row_after = conn.execute(
            "select label_ids, shared_room_opt_in from memory where memory_id = %s", (m_rc["memory_id"],)
        ).fetchone()
        conn.commit()
    assert dealx in row_after["label_ids"], (
        "retroactive reclassification must relabel memories referencing the artifact"
    )
    assert row_after["shared_room_opt_in"] is False, (
        "retroactive relabelling must automatically revoke shared_room_opt_in"
    )

    from session_svc.memory.hygiene import run_memory_hygiene

    idle_room = f.space("alice_m", [], name="Idle Hygiene Room", kind="private")
    old_ts = datetime.now(UTC) - timedelta(days=35)
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("update message set created_at = %s where space_id = %s", (old_ts, idle_room))
        conn.execute(
            """insert into memory (memory_id, scope, owner_id, kind, authority, status, title, body, created_by, created_at, updated_at)
               values ('mem_hyg_cand', 'personal', 'alice_m', 'preference', 'data', 'candidate', 'Old cand', 'Stale pref', 'alice_m', %s, %s)""",
            (old_ts, old_ts),
        )
        conn.execute(
            """insert into memory (memory_id, scope, owner_id, space_id, epoch, kind, authority, status, title, body, created_by, valid_until)
               values ('mem_hyg_exp', 'personal', 'alice_m', null, null, 'fact', 'data', 'active', 'Expired fact', 'Old deadline', 'alice_m', %s)""",
            (datetime.now(UTC) - timedelta(hours=2),),
        )
        conn.execute(
            """insert into memory (memory_id, scope, owner_id, space_id, epoch, kind, authority, status, title, body, created_by, created_at, updated_at)
               values ('mem_hyg_sess', 'session', 'alice_m', %s, 1, 'correction', 'directive', 'active', 'Idle sess', 'Old session rule', 'alice_m', %s, %s)""",
            (idle_room, old_ts, old_ts),
        )
        expired_total = run_memory_hygiene(conn)
        assert expired_total >= 3
        st_rows = dict(
            conn.execute(
                "select memory_id, status from memory where memory_id in ('mem_hyg_cand', 'mem_hyg_exp', 'mem_hyg_sess')"
            ).fetchall()
        )
        assert st_rows == {"mem_hyg_cand": "expired", "mem_hyg_exp": "expired", "mem_hyg_sess": "expired"}
