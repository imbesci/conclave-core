from __future__ import annotations

import json

from tests.conftest import ok


def test_barriers_citations_verification_promoting_and_rooms(mp):
    """Covers Round 3 Part 1 findings H1, H2, H3, M-a, M-c, L-a, L-b, L-c, L-d."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    p_move = f"r3_move_{tag}"
    p_conflict = f"r3_conf_{tag}"
    p_rev = f"r3_rev_{tag}"
    deal_man = f"deal_man_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_move,
                "display_name": "Mover",
                "email": f"{p_move}@t.local",
                "groups": [g_team],
                "barriers": ["public", deal_man],
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_conflict,
                "display_name": "Conflicter",
                "email": f"{p_conflict}@t.local",
                "groups": [g_team],
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_rev,
                "display_name": "Revokee",
                "email": f"{p_rev}@t.local",
                "groups": [g_team, g_titan],
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": p_move,
                        "display_name": "Mover",
                        "groups": [g_team],
                        "barriers": ["public"],
                    }
                ]
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": p_move,
                "display_name": "Mover",
                "external_oid": f"oid_{p_move}",
                "acg_groups": [g_team],
                "barrier": "public",
                "sync_barrier": True,
                "token_iat": 100,
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": p_move,
                "display_name": "Mover",
                "external_oid": f"oid_{p_move}",
                "acg_groups": [g_team],
                "barrier": "private",
                "sync_barrier": True,
                "token_iat": 200,
            },
        ),
        200,
    )
    move_bars = {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", p_move)
    }
    assert "private" in move_bars and deal_man in move_bars and "public" not in move_bars
    ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": p_move,
                        "display_name": "Mover",
                        "groups": [g_team],
                        "barriers": ["public"],
                    }
                ]
            },
        ),
        200,
    )
    move_bars2 = {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", p_move)
    }
    assert "public" in move_bars2 and deal_man in move_bars2 and "private" not in move_bars2
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": p_conflict, "op": "add_barrier", "barrier": "private"},
        ),
        200,
    )
    rec = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": p_conflict,
                        "display_name": "Conflicter",
                        "groups": [g_team],
                        "barriers": ["public"],
                    },
                    {"principal_id": p_rev, "display_name": "Revokee", "groups": [g_team]},
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == p_conflict and e["status"] == 409 for e in rec["errors"])
    rev_groups = {
        r["group_id"] for r in cf.sql("select group_id from principal_group where principal_id = %s", p_rev)
    }
    assert g_titan not in rev_groups

    pub_lid = ok(mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}), 200)["label_id"]
    room_cit = cf.space(alice, name="R3 Cit Verify", kind="private", members=[])
    grd_cit = ok(
        s.post(
            f"/v1/spaces/{room_cit}/grids",
            json={
                "created_by": alice,
                "title": "R3 Grid Citations",
                "questions": [{"title": "Q1", "question": "Val?", "answer_type": "text"}],
                "artifact_ids": [],
            },
        ),
        201,
    )
    t_cit = cf.task(room_cit, alice)
    cf.sql(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'sandbox', %s, %s::jsonb)""",
        t_cit["task_id"],
        t_cit["task_id"],
        pub_lid,
        f"cell_r3_{tag}",
        json.dumps({"code": "print(secret)", "stdout": "SECRET_SALARY=999k"}),
    )
    cf.sql(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'grids', %s, %s::jsonb)""",
        t_cit["task_id"],
        t_cit["task_id"],
        pub_lid,
        grd_cit["grid_id"],
        json.dumps({"title": "Removed Row Grid", "text": "REMOVED_ROW_SECRET_VAL"}),
    )
    ans = ok(
        s.post(
            f"/v1/tasks/{t_cit['task_id']}/deliver",
            json={"body": {"text": "Summary answer with figure 42."}},
        ),
        200,
    )
    chk_id = f"chk_r3_{tag}"
    from session_svc.verification.checks.settings import text_digest

    cf.sql(
        """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, root_task_id,
                                      label_ids, content_sha256, requested_by, status, claims_total, claims_passed, current, finished_at)
           values (%s, 'message', %s, %s, 1, %s, '{}', %s, %s, 'done', 1, 1, true, now())""",
        chk_id,
        ans["message_id"],
        room_cit,
        t_cit["task_id"],
        text_digest("Summary answer with figure 42."),
        alice,
    )
    cf.sql(
        """insert into content_claim (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
           values (%s, 1, 0, 30, 'fact', 'Summary answer with figure 42.', 'Summary', 'supported', 'agent',
                   %s::jsonb, %s::jsonb, 'Quoted from secret_salary.pdf')""",
        chk_id,
        json.dumps([{"quote": "SECRET_SALARY=999k", "artifact_id": "art_unpromoted", "page": 1}]),
        json.dumps([{"expr": "40 + 2 = 42"}]),
    )
    ok(s.post(f"/v1/spaces/{room_cit}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{room_cit}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans["message_id"]},
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/spaces/{room_cit}/promote",
            json={"actor": alice, "kind": "grid", "item_id": grd_cit["grid_id"]},
        ),
        200,
    )

    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": alice,
                "message_id": ans["message_id"],
                "server": "sandbox",
                "object_ref": f"cell_r3_{tag}",
            },
        ).status_code
        == 200
    )
    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": carol,
                "message_id": ans["message_id"],
                "server": "sandbox",
                "object_ref": f"cell_r3_{tag}",
            },
        ).status_code
        == 404
    )
    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": alice,
                "message_id": ans["message_id"],
                "server": "grids",
                "object_ref": grd_cit["grid_id"],
            },
        ).status_code
        == 200
    )
    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": carol,
                "message_id": ans["message_id"],
                "server": "grids",
                "object_ref": grd_cit["grid_id"],
            },
        ).status_code
        == 404
    )

    v_alice = ok(s.get(f"/v1/messages/{ans['message_id']}/verification", params={"viewer": alice}), 200)
    v_carol = ok(s.get(f"/v1/messages/{ans['message_id']}/verification", params={"viewer": carol}), 200)
    assert len(v_alice["claims"][0]["evidence"]) == 1 and "SECRET_SALARY" in json.dumps(v_alice["claims"])
    assert v_carol["claims"][0]["evidence"] == []
    assert v_carol["claims"][0]["calculations"] == []
    assert v_carol["claims"][0]["note"] == ""
    assert "SECRET_SALARY" not in json.dumps(v_carol)
    assert "art_unpromoted" not in json.dumps(v_carol)

    room_vf = cf.space(alice, name="R3 VFloor", kind="private", members=[])
    t_vf = cf.task(room_vf, alice)
    art_vf = ok(
        s.post(
            f"/v1/tasks/{t_vf['task_id']}/artifacts",
            json={
                "render_mode": "markdown",
                "title": "Unverified Memo",
                "name": "unverified.md",
                "content": "Agent memo without delivered verified answer.",
            },
        ),
        201,
    )
    ok(s.put(f"/v1/spaces/{room_vf}/verification-setting", json={"principal_id": alice, "mode": "off"}), 200)
    ok(s.post(f"/v1/spaces/{room_vf}/members", json={"principal_id": carol, "added_by": alice}), 200)
    orig_floor = cf.sql("select verification_floor from platform_config order by version desc limit 1")[0][
        "verification_floor"
    ]
    try:
        cf.sql("update platform_config set verification_floor = 'required'")
        assert (
            s.post(
                f"/v1/spaces/{room_vf}/promote",
                json={"actor": alice, "kind": "artifact", "item_id": art_vf["artifact_id"]},
            ).status_code
            == 409
        )
    finally:
        cf.sql("update platform_config set verification_floor = %s", orig_floor)

    div_id = f"r3_div_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_id,
                "display_name": "R3 Div",
                "label_mode": "per_person",
            },
        ),
        200,
    )
    multi_rm = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Multi Alt Closed",
                "created_by": alice,
                "members": [bob],
                "division_id": div_id,
                "admission": [[g_team], [g_titan]],
            },
        ),
        200,
    )["space_id"]
    ok(s.post(f"/v1/spaces/{multi_rm}/close", json={"actor": alice, "reason": "done"}), 200)
    ok(s.patch(f"/v1/divisions/{div_id}", json={"actor": admin, "label_mode": "strict"}), 200)
    assert s.post(f"/v1/spaces/{multi_rm}/reopen", json={"actor": alice}).status_code == 409
    div_after = ok(
        s.post(
            "/v1/divisions", json={"actor": admin, "division_id": div_id, "display_name": "R3 Div Renamed"}
        ),
        200,
    )
    assert div_after["label_mode"] == "strict"
    p_divmgr = f"r3_divmgr_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_divmgr,
                "display_name": "DivMgr",
                "email": f"{p_divmgr}@t.local",
                "groups": [g_team],
            },
        ),
        200,
    )
    cf.role(p_divmgr, "platform_admin")
    assert (
        s.post(
            "/v1/divisions",
            json={
                "actor": p_divmgr,
                "division_id": div_id,
                "display_name": "Try Relax",
                "label_mode": "per_person",
            },
        ).status_code
        == 403
    )

    room_ac = cf.space(alice, name="R3 FlagNote AC", kind="private", members=[carol])
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/grids",
            json={
                "created_by": alice,
                "title": "Clean Grid",
                "questions": [
                    {
                        "title": "Q1",
                        "question": "Check?",
                        "answer_type": "text",
                        "flag_rule": {"when": "contains", "value": "yes", "note": f"Project {tc} secret"},
                    }
                ],
                "artifact_ids": [],
            },
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/question-sets",
            json={
                "actor": alice,
                "space_id": room_ac,
                "name": "Clean QSet",
                "questions": [
                    {
                        "title": "Q1",
                        "question": "Check?",
                        "answer_type": "text",
                        "flag_rule": {"when": "contains", "value": "yes", "note": f"Project {tc} secret"},
                    }
                ],
            },
        ).status_code
        == 403
    )
