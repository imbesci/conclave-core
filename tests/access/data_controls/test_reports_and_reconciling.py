from __future__ import annotations

import json

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_barrier_reports_reconciling_patterns_and_propagation(mp):
    """Covers Round 4 Part 1 (N1–N6) and Part 2 (N1–N5, N8, N11)."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    def _claim_specific(artifact_id: str) -> str:
        for _ in range(40):
            claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
            assert claimed is not None, f"artifact {artifact_id} never claimed"
            if claimed["artifact_id"] == artifact_id:
                return claimed["claim"]
            ok(
                s.post(
                    f"/v1/file-text/{claimed['artifact_id']}/fail",
                    json={"claim": claimed["claim"], "error": "skip", "retry": True},
                ),
                200,
            )
        raise AssertionError(f"could not claim {artifact_id}")

    dx, dy = f"r4_dx_{tag}", f"r4_dy_{tag}"
    ok(s.post("/v1/barriers/conflicts", json={"actor": admin, "barrier_a": dx, "barrier_b": dy}), 200)
    pat = f"r4_pat_{tag}"
    ok(s.post("/v1/principals", json={"principal_id": pat, "display_name": "Pat", "groups": [g_team]}), 200)
    ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {"principal_id": pat, "display_name": "Pat", "groups": [g_team], "barriers": [dx]}
                ]
            },
        ),
        200,
    )
    assert (
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": pat,
                "display_name": "Pat",
                "external_oid": f"oid_{pat}",
                "acg_groups": [g_team],
                "barrier": dy,
                "sync_barrier": True,
                "token_iat": 100,
            },
        ).status_code
        == 409
    )
    assert set(ok(s.get(f"/v1/principals/{pat}"), 200)["barriers"]) == {dx}
    pat2 = f"r4_pat2_{tag}"
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": pat2,
                "display_name": "Pat2",
                "external_oid": f"oid_{pat2}",
                "acg_groups": [g_team],
                "barrier": dx,
                "sync_barrier": True,
                "token_iat": 100,
            },
        ),
        200,
    )
    rec_dx = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {"principal_id": pat2, "display_name": "Pat2", "groups": [g_team], "barriers": [dy]}
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == pat2 and e["status"] == 409 for e in rec_dx["errors"])
    assert set(ok(s.get(f"/v1/principals/{pat2}"), 200)["barriers"]) == {dx}

    leaver = f"r4_leaver_{tag}"
    bad_grp_u = f"r4_badg_{tag}"
    good_rev_u = f"r4_rev_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": leaver, "display_name": "Leaver", "groups": [g_team, g_titan]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": leaver, "op": "add_barrier", "barrier": "private"},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals", json={"principal_id": bad_grp_u, "display_name": "BadG", "groups": [g_team]}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": good_rev_u, "display_name": "GoodRev", "groups": [g_team, g_titan]},
        ),
        200,
    )
    rec_mix = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": leaver,
                        "display_name": "Leaver",
                        "active": False,
                        "groups": [],
                        "barriers": ["public"],
                    },
                    {
                        "principal_id": bad_grp_u,
                        "display_name": "BadG",
                        "groups": [g_team, f"no_such_grp_{tag}"],
                    },
                    {"principal_id": good_rev_u, "display_name": "GoodRev", "groups": [g_team]},
                ]
            },
        ),
        200,
    )
    assert cf.sql("select active from principal where principal_id = %s", leaver)[0]["active"] is False
    assert cf.sql("select group_id from principal_group where principal_id = %s", leaver) == []
    assert any(e["principal_id"] == leaver and e["status"] == 409 for e in rec_mix["errors"])
    assert any(e["principal_id"] == bad_grp_u and e["status"] == 400 for e in rec_mix["errors"])
    assert {
        r["group_id"]
        for r in cf.sql("select group_id from principal_group where principal_id = %s", good_rev_u)
    } == {g_team}

    desk_u = f"r4_desk_{tag}"
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": desk_u,
                "display_name": "DeskU",
                "external_oid": f"oid_{desk_u}",
                "acg_groups": [g_team],
                "barrier": "public",
                "sync_barrier": True,
                "token_iat": 100,
            },
        ),
        200,
    )
    ok(
        s.patch(
            f"/scim/v2/Users/{desk_u}",
            json={"Operations": [{"op": "add", "path": "barriers", "value": ["private"]}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{desk_u}"), 200)["barriers"]) == {"private"}
    ok(
        s.patch(
            f"/scim/v2/Users/{desk_u}",
            json={
                "Operations": [
                    {"op": "remove", "path": "barriers", "value": ["private"]},
                    {"op": "add", "path": "barriers", "value": ["public"]},
                ]
            },
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{desk_u}"), 200)["barriers"]) == {"public"}

    room_rep = cf.space(alice, name="R4 Rep Verify", kind="private", members=[bob])
    t_rep = cf.task(room_rep, alice)
    ans_rep = ok(
        s.post(f"/v1/tasks/{t_rep['task_id']}/deliver", json={"body": {"text": "Answer figure is 99."}}), 200
    )
    from session_svc.verification.checks.settings import text_digest

    chk_rep = f"chk_r4_{tag}"
    cf.sql(
        """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, root_task_id,
                                      label_ids, content_sha256, requested_by, status, claims_total, claims_passed, current, finished_at)
           values (%s, 'message', %s, %s, 1, %s, '{}', %s, %s, 'done', 1, 1, true, now())""",
        chk_rep,
        ans_rep["message_id"],
        room_rep,
        t_rep["task_id"],
        text_digest("Answer figure is 99."),
        alice,
    )
    cf.sql(
        """insert into content_claim (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
           values (%s, 1, 0, 19, 'fact', 'Answer figure is 99.', 'Answer', 'supported', 'agent',
                   %s::jsonb, '[]'::jsonb, 'From pre-join secret doc')""",
        chk_rep,
        json.dumps([{"server": "room_files", "object_ref": "art_hidden_r4", "quote": "SECRET_SALARY=999k"}]),
    )
    ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": alice,
                "message_id": ans_rep["message_id"],
                "claim_n": 1,
                "reason": "Check number",
            },
        ),
        201,
    )
    ok(
        s.post(
            "/v1/desk-approvals",
            json={
                "principal_id": bob,
                "subject_kind": "message",
                "subject_id": ans_rep["message_id"],
                "note": "PREJOIN_SECRET_NOTE",
            },
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{room_rep}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{room_rep}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_rep["message_id"]},
        ),
        200,
    )

    v_a = ok(s.get(f"/v1/messages/{ans_rep['message_id']}/verification", params={"viewer": alice}), 200)
    assert len(v_a["reports"]) == 1 and v_a["reports"][0]["quote"] == "SECRET_SALARY=999k"
    v_c = ok(s.get(f"/v1/messages/{ans_rep['message_id']}/verification", params={"viewer": carol}), 200)
    assert v_c["reports"] == []
    assert v_c["approvals"] == []
    assert "SECRET_SALARY" not in json.dumps(v_c)
    assert "PREJOIN_SECRET_NOTE" not in json.dumps(v_c)
    r_c = ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": carol,
                "message_id": ans_rep["message_id"],
                "claim_n": 1,
                "reason": "Probing claim",
            },
        ),
        201,
    )
    assert len(r_c["reports"]) == 1
    assert (
        r_c["reports"][0]["quote"] == ""
        and r_c["reports"][0]["object_ref"] == ""
        and r_c["reports"][0]["server"] == ""
    )
    assert "SECRET_SALARY" not in json.dumps(r_c) and "art_hidden_r4" not in json.dumps(r_c)

    room_ac = cf.space(alice, name="R4 RE2 AC", kind="private", members=[carol])
    g_uni = f"r4_uni_{tag}"
    try:
        ok(
            s.post(
                "/v1/groups",
                json={
                    "actor": admin,
                    "group_id": g_uni,
                    "display_name": "Unicode RE2",
                    "dlp_patterns": [
                        r"\bТитан\b",
                        r"\bØrsted\b",
                        r"Project\s+Hyperion",
                        r"\bGroß\b",
                        r"\bŁódź\b",
                        r"\bプロジェクト\b",
                        r"Проект\s+\w{3,}",
                        r"[А-Я]{2}\s?\d{6}",
                        "タイタン（仮称）",
                    ],
                },
            ),
            200,
        )
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_uni, "op": "add"}),
            200,
        )
        for blocked_txt in (
            "Проект Титан закрыт",
            "deal Ørsted now",
            "Project\u2028Hyperion",
            "deal Groß now",
            "deal Łódź now",
            "案件 プロジェクト 開始",
            "Проект Альфа",
            "Счет АБ 123456",
            "タイタン（仮称）",
        ):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": blocked_txt}},
                ).status_code
                == 403
            ), f"expected 403 for {blocked_txt!r}"
        for allowed_txt in ("Invoice AB 123456 paid", "Супертитан"):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": allowed_txt}},
                ).status_code
                == 200
            ), f"expected 200 for {allowed_txt!r}"
        for unsupported in (r"foo\b\s+bar", r"foo\B", r"a{,5}b", r"foo(?:a|\bbar)"):
            assert (
                s.post(
                    "/v1/groups",
                    json={
                        "actor": admin,
                        "group_id": g_uni,
                        "display_name": "Bad",
                        "dlp_patterns": [unsupported],
                    },
                ).status_code
                == 400
            ), f"expected 400 for unsupported pattern {unsupported!r}"
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_uni, "display_name": "Unicode RE2", "dlp_patterns": []},
            ),
            200,
        )

    late_kw = f"LATER4N2KW{tag.upper()}"
    late_text = f"Confidential memorandum discussing {late_kw} valuation metrics with more than sixty four characters."
    old_copy = ok(
        _upload(s, room_ac, alice, name="old_before_rule.pdf", text=late_text, sha=f"r4n2_old_{tag}"), 201
    )
    assert s.get(f"/v1/artifacts/{old_copy['artifact_id']}", params={"viewer": carol}).status_code == 200
    g_late = f"r4_late_{tag}"
    try:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_late, "display_name": "Late", "dlp_patterns": [late_kw]},
            ),
            200,
        )
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_late, "op": "add"}),
            200,
        )
        room_solo = cf.space(alice, name="R4 N2 Solo", kind="private", members=[])
        bg_new = ok(
            _upload(
                s, room_solo, alice, name="new_bg.pdf", text="", text_pending=True, sha=f"r4n2_new_{tag}"
            ),
            201,
        )
        cl_n2 = _claim_specific(bg_new["artifact_id"])
        ok(
            s.post(
                f"/v1/file-text/{bg_new['artifact_id']}/sections",
                json={
                    "claim": cl_n2,
                    "from_ord": 0,
                    "pages_read": 1,
                    "sections": [{"page": 1, "heading": "Page 1", "text": late_text}],
                },
            ),
            200,
        )
        ok(
            s.post(
                f"/v1/file-text/{bg_new['artifact_id']}/finish",
                json={"claim": cl_n2, "page_count": 1, "meta": {}},
            ),
            200,
        )
        assert (
            len(
                cf.sql("select label_ids from artifact where artifact_id = %s", old_copy["artifact_id"])[0][
                    "label_ids"
                ]
            )
            >= 1
        )
        assert s.get(f"/v1/artifacts/{old_copy['artifact_id']}", params={"viewer": carol}).status_code == 404
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_late, "display_name": "Late", "dlp_patterns": []},
            ),
            200,
        )

    n3_text = f"Neutral financial table {tag} with more than sixty four characters for inherited task cancellation test."
    n3_copy = ok(_upload(s, room_ac, alice, name="n3_pub.pdf", text=n3_text, sha=f"r4n3_a_{tag}"), 201)
    pub_lid = ok(mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}), 200)["label_id"]
    t_run = cf.task(room_ac, alice)
    t_done = cf.task(room_ac, alice)
    for t_obj in (t_run, t_done):
        cf.sql(
            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
               values (%s, %s, %s, 'room_files', %s, %s::jsonb)""",
            t_obj["task_id"],
            t_obj["task_id"],
            pub_lid,
            n3_copy["artifact_id"],
            json.dumps({"artifact_id": n3_copy["artifact_id"]}),
        )
    ans_n3 = ok(
        s.post(f"/v1/tasks/{t_done['task_id']}/deliver", json={"body": {"text": "Delivered from n3_pub"}}),
        200,
    )
    room_ab = cf.space(alice, name="R4 N3 AB", kind="private", members=[bob])
    ok(
        _upload(
            s, room_ab, alice, name="n3_titan.pdf", text=n3_text, label_groups=[g_titan], sha=f"r4n3_b_{tag}"
        ),
        201,
    )
    ok(
        s.post(f"/v1/spaces/{room_ac}/uploads/{n3_copy['artifact_id']}/read-again", json={"viewer": alice}),
        200,
    )
    cl_n3 = _claim_specific(n3_copy["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{n3_copy['artifact_id']}/sections",
            json={
                "claim": cl_n3,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "Page 1", "text": n3_text}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{n3_copy['artifact_id']}/finish",
            json={"claim": cl_n3, "page_count": 1, "meta": {}},
        ),
        200,
    )
    assert cf.sql("select status from task where task_id = %s", t_run["task_id"])[0]["status"] == "cancelled"
    ans_n3_lids = cf.sql("select label_ids from message where message_id = %s", ans_n3["message_id"])[0][
        "label_ids"
    ]
    assert len(ans_n3_lids) >= 2
    assert (
        cf.sql(
            "select count(*)::int as c from audit_event where stream = 'content_guard' and record_id = %s",
            n3_copy["artifact_id"],
        )[0]["c"]
        >= 1
    )

    dave_n4 = f"r4_dave_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": dave_n4, "display_name": "DaveN4", "groups": [g_team]}
        ),
        200,
    )
    room_dn4 = cf.space(dave_n4, name="R4 N4 Dave", kind="private", members=[carol])
    n4_text = f"Clean public spreadsheet summary {tag} with more than sixty four characters for metadata isolation test."
    dave_n4_art = ok(
        _upload(s, room_dn4, dave_n4, name="dave_clean.xlsx", text=n4_text, sha=f"r4n4_dave_{tag}"), 201
    )
    room_mal = cf.space(carol, name="R4 N4 Carol Solo", kind="private", members=[])
    mal_bg = ok(
        _upload(s, room_mal, carol, name="mal_sheet.xlsx", text="", text_pending=True, sha=f"r4n4_mal_{tag}"),
        201,
    )
    cl_n4 = _claim_specific(mal_bg["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{mal_bg['artifact_id']}/sections",
            json={
                "claim": cl_n4,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "Page 1", "text": n4_text}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{mal_bg['artifact_id']}/finish",
            json={"claim": cl_n4, "page_count": 1, "meta": {"sheets": ["Summary", f"Project {tc}"]}},
        ),
        200,
    )
    assert (
        cf.sql("select label_ids from artifact where artifact_id = %s", dave_n4_art["artifact_id"])[0][
            "label_ids"
        ]
        == []
    )
    assert s.get(f"/v1/artifacts/{dave_n4_art['artifact_id']}", params={"viewer": carol}).status_code == 200

    div_n8 = f"r4_div_n8_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_n8,
                "display_name": "R4 N8 Div",
                "group_ids": [g_team, g_titan],
            },
        ),
        200,
    )
    sp_n8 = ok(
        s.post(
            f"/v1/divisions/{div_n8}/spaces",
            json={"actor": admin, "name": f"Project {tc} Room", "admission": [[g_titan]]},
        ),
        200,
    )["space_id"]
    assert (
        s.patch(
            f"/v1/spaces/{sp_n8}/admission",
            json={"actor": admin, "admission": [[g_team]]},
        ).status_code
        == 403
    )
