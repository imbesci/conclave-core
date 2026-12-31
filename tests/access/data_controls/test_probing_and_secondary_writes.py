from __future__ import annotations

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_barriers_sync_none_of_and_probing_hold_together(mp):
    """Covers P1-C1, P1-C2, P1-H5, P1-H7, P1-H8, P1-H9, P1-H10, P1-M (self-conflict & batch no-ops)."""
    cf, s, p = mp["cf"], mp["s"], mp["p"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, g_excl = mp["g_team"], mp["g_titan"], mp["g_excl"]
    tag = mp["tag"]

    p_wall = f"mp_wall_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_wall,
                "display_name": "Wall User",
                "barrier": "private",
                "groups": [g_team],
            },
        )
    )
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": p_wall, "barrier": f"deal_a_{tag}", "op": "add_barrier"}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_wall}"), 200)["barriers"]) == {"private", f"deal_a_{tag}"}
    p_pub = f"mp_pub_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_pub,
                "display_name": "Public User",
                "barrier": "public",
                "groups": [g_team],
            },
        )
    )
    pub_room = cf.space(p_pub, name="Public Wall Check", kind="private")
    assert (
        s.post(f"/v1/spaces/{pub_room}/members", json={"principal_id": p_wall, "added_by": p_pub}).status_code
        == 403
    )
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": p_wall, "barrier": "private", "op": "remove_barrier"}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_wall}"), 200)["barriers"]) == {f"deal_a_{tag}"}

    p_sync = f"mp_sync_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_sync,
                "display_name": "Sync User",
                "barrier": "private",
                "groups": [g_team],
            },
        )
    )
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": p_sync, "barrier": f"zdeal_{tag}", "op": "add_barrier"}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {"private", f"zdeal_{tag}"}
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": p_sync,
                "display_name": "Sync User",
                "external_oid": f"oid_{tag}",
                "acg_groups": [g_team],
                "barrier": "private",
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {"private", f"zdeal_{tag}"}
    ok(
        s.patch(
            f"/scim/v2/Users/{p_sync}",
            json={"Operations": [{"op": "add", "path": "barriers", "value": [f"scim_x_{tag}"]}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {
        "private",
        f"zdeal_{tag}",
        f"scim_x_{tag}",
    }
    ok(
        s.patch(
            f"/scim/v2/Users/{p_sync}",
            json={"Operations": [{"op": "remove", "path": "barriers", "value": [f"scim_x_{tag}"]}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {"private", f"zdeal_{tag}"}

    assert s.post(
        "/v1/principals",
        json={
            "principal_id": f"mp_selfc_{tag}",
            "display_name": "Self Conflict",
            "barriers": ["public", "private"],
        },
    ).status_code in (400, 409)

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    noop_room = cf.space(alice, name="Noop Room", kind="private", members=[bob])
    t_noop = cf.task(noop_room, alice)
    ep_before = ok(s.get(f"/v1/spaces/{noop_room}", params={"viewer": alice}), 200)["current_epoch"]
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={
                "events": [
                    {"principal_id": alice, "group_id": g_team, "op": "add"},
                    {"principal_id": alice, "group_id": g_excl, "op": "remove"},
                ]
            },
        ),
        200,
    )
    assert ok(s.get(f"/v1/spaces/{noop_room}", params={"viewer": alice}), 200)["current_epoch"] == ep_before
    assert ok(s.get(f"/v1/tasks/{t_noop['task_id']}"), 200)["status"] == "running"
    ok(s.post(f"/v1/tasks/{t_noop['task_id']}/status", json={"status": "cancelled"}), 200)

    lid_excl = ok(
        p.post("/v1/labels:intern", json={"all_of": [g_team], "any_of": [], "none_of": [g_excl]}), 200
    )["label_id"]
    assert lid_excl > 0
    excl_room = cf.space(alice, name="Excl Revoke Room", kind="private", members=[bob])
    t_excl = cf.task(excl_room, alice)
    ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_excl, "op": "add"}), 200)
    assert ok(s.get(f"/v1/tasks/{t_excl['task_id']}"), 200)["status"] == "cancelled"
    ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_excl, "op": "remove"}), 200)

    r_unheld = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Probe Room",
            "created_by": carol,
            "admission": [[g_team], [g_titan]],
        },
    )
    assert r_unheld.status_code == 403
    r_unk = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Unk Room",
            "created_by": alice,
            "admission": [["nonexistent_secret_grp_xyz"]],
        },
    )
    assert r_unk.status_code == 403 and "nonexistent_secret_grp_xyz" not in r_unk.text
    assert r_unk.json() == r_unheld.json()
    assert (
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Strict Multi Private",
                "created_by": alice,
                "admission": [[g_team], [g_titan]],
                "label_mode": "strict",
            },
        ).status_code
        == 400
    )
    strict_div = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "division",
                "name": "Strict Multi Div",
                "created_by": alice,
                "admission": [[g_team], [g_titan]],
                "label_mode": "strict",
            },
        ),
        200,
    )["space_id"]
    ok(_upload(s, strict_div, alice, name="clean_div.pdf", text="Clean division upload"), 201)

    div_id = f"div_mb_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={"actor": admin, "division_id": div_id, "display_name": "MultiB Div", "group_ids": [g_team]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": admin,
                "display_name": "Admin",
                "barriers": ["public", f"deal_q_{tag}"],
                "groups": [g_team],
            },
        ),
        200,
    )
    div_sp = ok(
        s.post(
            f"/v1/divisions/{div_id}/spaces",
            json={"actor": admin, "name": "MultiB Desk", "admission": [[g_team]]},
        ),
        200,
    )
    div_row = cf.sql("select barriers from space where space_id = %s", div_sp["space_id"])[0]
    assert set(div_row["barriers"]) == {"public", f"deal_q_{tag}"}


def test_prompt_taint_share_answer_steer_and_secondary_writes(mp):
    """Covers P1-C3, P2-H1, P2-H2, P2-H3, P2-H4, P2-H11, P2-M1, P2-M2."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_titan, tc = mp["g_titan"], mp["titan_code"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    room_ab = cf.space(alice, name="Prompt AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="Prompt AC", kind="private", members=[carol])

    assert (
        s.post(
            "/v1/tasks",
            json={
                "space_id": room_ac,
                "requested_by": alice,
                "agent_role": "lead",
                "prompt": f"Analyze Project {tc}",
            },
        ).status_code
        == 403
    )

    t_ab = ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": room_ab,
                "requested_by": alice,
                "agent_role": "lead",
                "prompt": f"Analyze Project {tc}",
            },
        ),
        200,
    )
    delivered = ok(
        s.post(
            f"/v1/tasks/{t_ab['task_id']}/deliver", json={"body": {"text": "Clean summary with no keywords"}}
        ),
        200,
    )
    assert len(delivered["label_ids"]) >= 1
    assert (
        s.post(
            f"/v1/messages/{delivered['message_id']}/share",
            json={"shared_by": alice, "target_space_id": room_ac},
        ).status_code
        == 403
    )

    t_ac = cf.task(room_ac, alice)
    assert (
        s.post(
            f"/v1/tasks/{t_ac['task_id']}/steer:screen",
            json={"author": alice, "text": f"Focus on Project {tc}"},
        ).status_code
        == 403
    )
    t_ab2 = cf.task(room_ab, alice)
    st_ok = ok(
        s.post(
            f"/v1/tasks/{t_ab2['task_id']}/steer:screen",
            json={"author": alice, "text": f"Focus on Project {tc}"},
        ),
        200,
    )
    assert len(st_ok["label_ids"]) >= 1
    assert len(ok(s.get(f"/v1/tasks/{t_ab2['task_id']}/label-set"), 200)["label_ids"]) >= 1
    ok(s.post(f"/v1/tasks/{t_ac['task_id']}/status", json={"status": "cancelled"}), 200)
    ok(s.post(f"/v1/tasks/{t_ab2['task_id']}/status", json={"status": "cancelled"}), 200)

    evasion_zw = f"Pr\u200boject {tc}"
    evasion_cyr = f"Pr\u043eject {tc}"
    for tricky in (evasion_zw, evasion_cyr):
        assert (
            s.post(
                f"/v1/spaces/{room_ac}/messages",
                json={"author": alice, "kind": "chat", "body": {"text": tricky}},
            ).status_code
            == 403
        )

    for bad_re in (r"(a+)\1", r"(?=foo)foo"):
        assert (
            s.post(
                "/v1/groups",
                json={"group_id": f"redos_{mp['tag']}", "display_name": "ReDoS", "dlp_patterns": [bad_re]},
            ).status_code
            == 400
        )

    ok(
        s.post(
            "/v1/groups", json={"group_id": g_titan, "display_name": "Titan Reseeded", "allow_release": False}
        ),
        200,
    )
    grp_row = next(g for g in ok(s.get("/v1/groups"), 200) if g["group_id"] == g_titan)
    assert len(grp_row["dlp_patterns"]) >= 1 and len(grp_row["sensitivity_labels"]) >= 1

    assert (
        s.post(
            "/v1/spaces",
            json={"kind": "private", "name": f"Project {tc} Room", "created_by": alice, "members": [carol]},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/grids",
            json={
                "created_by": alice,
                "title": f"Project {tc} Grid",
                "questions": [{"title": "Q1", "question": "What?", "answer_type": "text"}],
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
                "name": f"Project {tc} Set",
                "questions": [{"title": "Q1", "question": "What?", "answer_type": "text"}],
            },
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/monitor-drafts",
            json={"requested_by": alice, "request": f"Watch Project {tc} pricing"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/skills",
            json={
                "actor": admin,
                "slug": f"global-leak-{mp['tag']}",
                "scope": "global",
                "name": f"Project {tc} Global Skill",
                "instructions": "Summarize deal terms.",
            },
        ).status_code
        == 403
    )
