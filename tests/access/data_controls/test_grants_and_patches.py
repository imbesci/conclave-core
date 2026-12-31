from __future__ import annotations

import json

from tests.conftest import ok


def test_unchecked_reports_grants_before_hire_and_patches(mp):
    """Covers Round 5 findings R5-1, R5-2, R5-3, R5-4, R5-5, R5-6 + malformed-barrier leaver & [ｦ-ﾟ] nits."""
    cf, s = mp["cf"], mp["s"]
    alice, carol, admin = mp["alice"], mp["carol"], mp["admin"]
    g_team, g_titan, tag = mp["g_team"], mp["g_titan"], mp["tag"]

    r5_role = f"r5_lead_{tag}"
    ok(
        s.post(
            "/v1/agent-definitions",
            json={"role": r5_role, "version": 1, "description": "R5 Lead", "tools": ["room_files.*"]},
        ),
        200,
    )
    room_u = cf.space(alice, name="R5 Unchecked Rep", kind="private", members=[])
    t_u = cf.task(room_u, alice, role=r5_role)
    ans_u = ok(
        s.post(f"/v1/tasks/{t_u['task_id']}/deliver", json={"body": {"text": "Unchecked answer 123."}}), 200
    )
    ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": alice,
                "message_id": ans_u["message_id"],
                "evidence": {
                    "server": "room_files",
                    "object_ref": "art_hidden_r5",
                    "quote": "SECRET_SALARY=999k",
                },
                "reason": "PREJOIN_SECRET_REASON",
            },
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{room_u}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{room_u}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_u["message_id"]},
        ),
        200,
    )
    v_alice_u = ok(s.get(f"/v1/messages/{ans_u['message_id']}/verification", params={"viewer": alice}), 200)
    assert len(v_alice_u["reports"]) == 1 and v_alice_u["reports"][0]["quote"] == "SECRET_SALARY=999k"
    v_carol_u = ok(s.get(f"/v1/messages/{ans_u['message_id']}/verification", params={"viewer": carol}), 200)
    assert v_carol_u["reports"] == []
    assert "SECRET_SALARY" not in json.dumps(v_carol_u) and "PREJOIN_SECRET_REASON" not in json.dumps(
        v_carol_u
    )
    r_carol_u = ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": carol,
                "message_id": ans_u["message_id"],
                "evidence": {"server": "room_files", "object_ref": "carol_ref", "quote": "carol_quote"},
                "reason": "Carol report",
            },
        ),
        201,
    )
    assert "SECRET_SALARY" not in json.dumps(r_carol_u) and "art_hidden_r5" not in json.dumps(r_carol_u)
    assert "PREJOIN_SECRET_REASON" not in json.dumps(r_carol_u)
    assert len(r_carol_u["reports"]) == 1 and r_carol_u["reports"][0]["quote"] == ""

    newhire = f"r5_newhire_{tag}"
    rec_nh = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": newhire,
                        "display_name": "NewHire",
                        "groups": [g_titan],
                        "barriers": ["public", "private"],
                    },
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == newhire and e["status"] == 409 for e in rec_nh["errors"])
    assert cf.sql("select 1 from principal where principal_id = %s", newhire) == []

    analyst = f"r5_analyst_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": analyst, "display_name": "Analyst", "groups": [g_team]}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": analyst, "op": "add_barrier", "barrier": "public"},
        ),
        200,
    )
    rec_an = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": analyst,
                        "display_name": "Analyst",
                        "groups": [g_titan],
                        "barriers": ["private"],
                        "is_compliance": True,
                    }
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == analyst and e["status"] == 409 for e in rec_an["errors"])
    an_groups = {
        r["group_id"] for r in cf.sql("select group_id from principal_group where principal_id = %s", analyst)
    }
    assert g_titan not in an_groups and g_team not in an_groups
    assert ok(s.get(f"/v1/principals/{analyst}"), 200)["is_compliance"] is False

    prehire = f"r5_prehire_{tag}"
    ok(
        s.post(
            "/scim/v2/Users",
            json={
                "userName": f"{prehire}@t.local",
                "displayName": "PreHire",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public"]},
            },
        ),
        201,
    )
    pre_pid = cf.sql("select principal_id from principal where lower(upn) = %s", f"{prehire}@t.local")[0][
        "principal_id"
    ]
    assert set(ok(s.get(f"/v1/principals/{pre_pid}"), 200)["barriers"]) == {"public"}

    patch_leaver = f"r5_pleaver_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": patch_leaver, "display_name": "PLeaver", "groups": [g_team, g_titan]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": patch_leaver, "op": "add_barrier", "barrier": "private"},
        ),
        200,
    )
    ok(
        s.patch(
            f"/scim/v2/Users/{patch_leaver}",
            json={
                "Operations": [
                    {"op": "replace", "path": "barriers", "value": ["public"]},
                    {"op": "replace", "path": "active", "value": False},
                ]
            },
        ),
        200,
    )
    assert cf.sql("select active from principal where principal_id = %s", patch_leaver)[0]["active"] is False
    assert cf.sql("select group_id from principal_group where principal_id = %s", patch_leaver) == []

    badb_leaver = f"r5_badb_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": badb_leaver, "display_name": "BadB", "groups": [g_team]}
        ),
        200,
    )
    rec_badb = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": badb_leaver,
                        "display_name": "BadB",
                        "active": False,
                        "groups": [],
                        "barriers": ["INVALID BARRIER!"],
                    },
                ]
            },
        ),
        200,
    )
    assert cf.sql("select active from principal where principal_id = %s", badb_leaver)[0]["active"] is False
    assert any(e["principal_id"] == badb_leaver and e["status"] == 400 for e in rec_badb["errors"])

    g_r5re = f"r5_re_{tag}"
    for bad_pat in (
        r"(?:\b\d{4}-){3}\d{4}\b",
        r"foo\|\bbar",
        r"(?:a|\b\d{4}-)+",
        r"card (?:\(\d{4}[)]|\b\d{4})",
        "[ｦ-ﾟ]",
    ):
        assert (
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_r5re, "display_name": "BadR5", "dlp_patterns": [bad_pat]},
            ).status_code
            == 400
        ), f"expected 400 for {bad_pat!r}"

    bad_pre1 = f"r6_badpre1_{tag}"
    assert (
        s.post(
            "/scim/v2/Users",
            json={
                "userName": f"{bad_pre1}@t.local",
                "displayName": "BadPre1",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public", "deal titan"]},
            },
        ).status_code
        == 400
    )
    assert cf.sql("select 1 from principal where lower(upn) = %s", f"{bad_pre1}@t.local") == []

    bad_pre2 = f"r6_badpre2_{tag}"
    assert (
        s.post(
            "/scim/v2/Users",
            json={
                "userName": f"{bad_pre2}@t.local",
                "displayName": "BadPre2",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public", "private"]},
            },
        ).status_code
        == 409
    )
    assert cf.sql("select 1 from principal where lower(upn) = %s", f"{bad_pre2}@t.local") == []

    assert (
        s.put(
            f"/scim/v2/Users/{pre_pid}",
            json={
                "userName": f"{prehire}@t.local",
                "displayName": "PreHire",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public", "deal titan"]},
            },
        ).status_code
        == 400
    )
    assert set(ok(s.get(f"/v1/principals/{pre_pid}"), 200)["barriers"]) == {"public"}

    rec_pre = f"r6_recpre_{tag}"
    rec_r6 = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": rec_pre,
                        "display_name": "RecPre",
                        "active": False,
                        "groups": [],
                        "barriers": ["public", "private"],
                    },
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == rec_pre and e["status"] == 409 for e in rec_r6["errors"])
    assert cf.sql("select 1 from principal where principal_id = %s", rec_pre) == []

    no_act = f"r6_noact_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": no_act, "display_name": "NoAct", "groups": [g_team], "can_act": False},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events", json={"principal_id": no_act, "op": "add_barrier", "barrier": "public"}
        ),
        200,
    )
    rec_ca = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": no_act,
                        "display_name": "NoAct",
                        "groups": [g_team],
                        "barriers": ["private"],
                        "can_act": True,
                    },
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == no_act and e["status"] == 409 for e in rec_ca["errors"])
    assert cf.sql("select can_act from principal where principal_id = %s", no_act)[0]["can_act"] is False
