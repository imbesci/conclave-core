from __future__ import annotations

import json

import pytest

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_barriers_settling_citations_and_forks(mp):
    """Covers Round 2 Part 1 & Part 2 blockers B1-B5, M1, M3-M5, L2, L3, N1, N2, N4."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    b1_user = f"b1u_{tag}"
    b1_deal = f"b1_deal_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": b1_user, "display_name": "B1 User", "groups": [g_team]}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": b1_user,
                "display_name": "B1 User",
                "external_oid": f"oid_b1_{tag}",
                "acg_groups": [g_team],
                "barrier": b1_deal,
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events", json={"principal_id": b1_user, "barrier": b1_deal, "op": "add_barrier"}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": b1_user,
                "display_name": "B1 User",
                "external_oid": f"oid_b1_{tag}",
                "acg_groups": [g_team],
                "barrier": "public",
                "sync_barrier": True,
                "token_iat": 1001,
            },
        ),
        200,
    )
    b1_rows = {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", b1_user)
    }
    assert b1_deal in b1_rows and "public" in b1_rows

    scim_u = f"scim_r2_{tag}"
    scim_deal = f"scim_deal_{tag}"
    ok(
        s.post("/scim/v2/Users", json={"userName": scim_u, "displayName": "SCIM R2", "barrier": scim_deal}),
        201,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": scim_u, "barrier": scim_deal, "op": "add_barrier"},
        ),
        200,
    )
    ok(
        s.patch(
            f"/scim/v2/Users/{scim_u}",
            json={"Operations": [{"op": "remove", "path": "barriers", "value": [scim_deal]}]},
        ),
        200,
    )
    assert scim_deal in {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", scim_u)
    }
    ok(
        s.put(
            f"/scim/v2/Users/{scim_u}", json={"userName": scim_u, "displayName": "SCIM R2", "barriers": []}
        ),
        200,
    )
    assert scim_deal in {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", scim_u)
    }

    b2_u = f"b2u_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": b2_u, "display_name": "B2 User", "barrier": "public", "groups": [g_team]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": b2_u,
                "display_name": "B2 User",
                "external_oid": f"oid_b2_{tag}",
                "acg_groups": [g_team],
                "barrier": "private",
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    assert {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", b2_u)
    } == {"private"}

    m4_u = f"m4u_{tag}"
    c_a, c_b = f"conf_a_{tag}", f"conf_b_{tag}"
    ok(
        s.post("/v1/principals", json={"principal_id": m4_u, "display_name": "M4 User", "groups": [g_team]}),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": m4_u,
                "display_name": "M4 User",
                "external_oid": f"oid_m4_{tag}",
                "acg_groups": [g_team],
                "barrier": c_a,
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    ok(
        s.post("/v1/entitlements/events", json={"principal_id": m4_u, "barrier": c_b, "op": "add_barrier"}),
        200,
    )
    conf_res = ok(
        s.post("/v1/barriers/conflicts", json={"actor": admin, "barrier_a": c_a, "barrier_b": c_b}),
        200,
    )
    assert m4_u in conf_res["conflicting_principals"]
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": m4_u,
                "display_name": "M4 User",
                "external_oid": f"oid_m4_{tag}",
                "acg_groups": [g_team],
                "barrier": c_a,
                "sync_barrier": True,
                "token_iat": 1001,
            },
        ),
        200,
    )

    from session_svc.spaces.epochs import settle_entitlements

    with pytest.raises(TypeError), cf.tx() as conn:
        settle_entitlements(conn, alice)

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
    cit_room = cf.space(alice, name="Cit B4 Room", kind="private", members=[bob])
    pre_msg = ok(
        s.post(
            f"/v1/spaces/{cit_room}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "PRE-JOIN-CHAT-SECRET"}},
        ),
        200,
    )
    pre_mem = ok(
        s.post(f"/v1/spaces/{cit_room}/memories", json={"created_by": alice, "body": "PRE-JOIN-MEM-SECRET"}),
        200,
    )
    pre_grid = ok(
        s.post(
            f"/v1/spaces/{cit_room}/grids",
            json={
                "created_by": alice,
                "title": "Pre-join Grid",
                "questions": [{"title": "Q", "question": "Salary?", "answer_type": "text"}],
                "artifact_ids": [],
            },
        ),
        201,
    )
    t_cit = cf.task(cit_room, alice)
    cf.sql(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'memory', %s, %s::jsonb),
                  (%s, %s, %s, 'conclave', %s, %s::jsonb),
                  (%s, %s, %s, 'grids', %s, %s::jsonb)""",
        t_cit["task_id"],
        t_cit["task_id"],
        mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"],
        pre_mem["memory_id"],
        json.dumps({"kind": "memory", "text": "PRE-JOIN-MEM-SECRET"}),
        t_cit["task_id"],
        t_cit["task_id"],
        mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"],
        pre_msg["message_id"],
        json.dumps({"kind": "passage", "text": "PRE-JOIN-CHAT-SECRET", "from_space": cit_room}),
        t_cit["task_id"],
        t_cit["task_id"],
        mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"],
        f"{pre_grid['grid_id']}#abcd1234",
        json.dumps({"kind": "passage", "text": "PRE-JOIN-GRID-SECRET"}),
    )
    ans_cit = ok(
        s.post(f"/v1/tasks/{t_cit['task_id']}/deliver", json={"body": {"text": "Clean summary"}}), 200
    )
    ok(s.post(f"/v1/spaces/{cit_room}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{cit_room}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_cit["message_id"]},
        ),
        200,
    )
    for srv_name, ref_val in (
        ("memory", pre_mem["memory_id"]),
        ("conclave", pre_msg["message_id"]),
        ("grids", f"{pre_grid['grid_id']}#abcd1234"),
    ):
        assert (
            s.get(
                "/v1/citations",
                params={
                    "server": srv_name,
                    "object_ref": ref_val,
                    "viewer": carol,
                    "message_id": ans_cit["message_id"],
                },
            ).status_code
            == 404
        )

    fork_room = cf.space(alice, name="Fork Quarantine", kind="private", members=[carol])
    pend_up = ok(
        _upload(s, fork_room, alice, name="pending.pdf", text="Pending scan", text_pending=True), 201
    )
    assert s.get(f"/v1/artifacts/{pend_up['artifact_id']}", params={"viewer": carol}).status_code == 404
    carol_msg = ok(
        s.post(
            f"/v1/spaces/{fork_room}/messages",
            json={"author": carol, "kind": "chat", "body": {"text": "Fork here"}},
        ),
        200,
    )
    forked = ok(
        s.post(
            f"/v1/spaces/{fork_room}/fork",
            json={"actor": carol, "up_to_message_id": carol_msg["message_id"], "name": "Carol Fork"},
        ),
        201,
    )
    forked_arts = cf.sql(
        "select artifact_id, name, classification_state from artifact where space_id = %s", forked["space_id"]
    )
    assert not any(a["name"] == "pending.pdf" for a in forked_arts)

    div_st = f"div_st_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_st,
                "display_name": "Strict Div",
                "group_ids": [g_team],
                "label_mode": "strict",
            },
        ),
        200,
    )
    assert (
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Inh Strict",
                "created_by": alice,
                "division_id": div_st,
                "admission": [[g_team], [g_titan]],
            },
        ).status_code
        == 400
    )
    div_flex = f"div_fl_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_flex,
                "display_name": "Flex Div",
                "group_ids": [g_team],
                "label_mode": "per_person",
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Multi Flex",
                "created_by": alice,
                "division_id": div_flex,
                "admission": [[g_team], [g_titan]],
            },
        ),
        200,
    )
    assert (
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_flex,
                "display_name": "Flex Div",
                "group_ids": [g_team],
                "label_mode": "strict",
            },
        ).status_code
        == 409
    )

    ver_room = cf.space(alice, name="Subagent Verify Room", kind="private", members=[bob])
    ok(
        s.put(
            f"/v1/spaces/{ver_room}/verification-setting", json={"principal_id": alice, "mode": "required"}
        ),
        200,
    )
    t_root = cf.task(ver_room, alice)
    t_child = ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": ver_room,
                "requested_by": alice,
                "agent_role": "lead",
                "parent_task_id": t_root["task_id"],
            },
        ),
        200,
    )
    sub_art = ok(
        s.post(
            f"/v1/tasks/{t_child['task_id']}/artifacts",
            json={
                "name": "sub_note.md",
                "title": "Subagent Note",
                "render_mode": "markdown",
                "content": "# Clean subagent summary",
            },
        ),
        201,
    )
    sub_bin = ok(
        s.post(
            "/v1/artifacts",
            json={
                "space_id": ver_room,
                "task_id": t_child["task_id"],
                "epoch": 1,
                "label_ids": [],
                "uri": f"file:///tmp/sub_{tag}.xlsx",
                "kind": "xlsx",
                "name": "sub_model.xlsx",
                "size_bytes": 128,
            },
        ),
        200,
    )
    ok(
        s.post(f"/v1/tasks/{t_root['task_id']}/deliver", json={"body": {"text": "Unverified root answer"}}),
        200,
    )
    ok(s.post(f"/v1/spaces/{ver_room}/members", json={"principal_id": carol, "added_by": alice}), 200)
    assert (
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_art["artifact_id"]},
        ).status_code
        == 409
    )
    assert (
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_bin["artifact_id"]},
        ).status_code
        == 409
    )
    ok(s.put(f"/v1/spaces/{ver_room}/verification-setting", json={"principal_id": alice, "mode": "off"}), 200)
    ok(
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_art["artifact_id"]},
        ),
        200,
    )
    assert (
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_bin["artifact_id"]},
        ).status_code
        == 409
    )

    room_ac = cf.space(alice, name="N2 AC", kind="private", members=[carol])
    clean_doc = ok(
        s.post(
            f"/v1/spaces/{room_ac}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/rev_{tag}.docx",
                "name": "rev.docx",
                "kind": "docx",
                "size_bytes": 100,
                "meta": {"raw_sha256": f"rev_sha_{tag}"},
                "chunks": [{"page": 1, "text": "Clean text"}],
            },
        ),
        201,
    )
    clean_cmt = ok(
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{clean_doc['artifact_id']}/comments",
            json={"author": alice, "body": "Please tighten section 1"},
        ),
        201,
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{clean_doc['artifact_id']}/reviews",
            json={
                "actor": alice,
                "comment_ids": [clean_cmt["comment_id"]],
                "instruction": f"Check Project {tc} terms",
                "blocks": [{"ref": "p1", "text": "Clean text"}],
            },
        ).status_code
        == 403
    )
    wf_ac = ok(
        s.post(
            "/v1/workflows",
            json={
                "actor": alice,
                "name": "AC Workflow",
                "scope": "space",
                "space_id": room_ac,
                "instructions": "Summarize room",
            },
        ),
        200,
    )
    assert (
        s.post(
            f"/v1/workflows/{wf_ac['workflow_id']}/run",
            json={"actor": alice, "input": f"Focus on Project {tc}"},
        ).status_code
        == 403
    )

    ok(
        s.post(
            "/v1/groups",
            json={"actor": admin, "group_id": f"n4_grp_{tag}", "display_name": "N4 Group"},
        ),
        200,
    )
    assert (
        s.post(
            "/v1/groups",
            json={"actor": carol, "group_id": f"n4_grp_{tag}", "display_name": "Carol Hijack"},
        ).status_code
        == 403
    )
