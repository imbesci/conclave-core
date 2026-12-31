from __future__ import annotations

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_promoting_citations_diagrams_and_deferred_quarantine(mp):
    """Covers P1-C4, P1-H1, P1-H2, P1-H4, P2-H5, P2-H6, P1-M (body screening)."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]
    tc = mp["titan_code"]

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
    room = cf.space(alice, name="Promote Harden", kind="private", members=[bob])

    diag = ok(
        s.post(
            f"/v1/spaces/{room}/diagrams",
            json={
                "created_by": alice,
                "title": "Clean Org Chart",
                "scene": {
                    "type": "excalidraw",
                    "version": 2,
                    "elements": [
                        {
                            "id": "n1",
                            "type": "rectangle",
                            "x": 0,
                            "y": 0,
                            "width": 100,
                            "height": 50,
                            "text": "Clean",
                        }
                    ],
                },
            },
        ),
        201,
    )
    ok(
        s.post(
            f"/v1/diagrams/{diag['artifact_id']}/live-op",
            json={
                "principal_id": alice,
                "client_id": "cli_1",
                "op": "elements",
                "base_version": 1,
                "elements": [
                    {
                        "id": "n1",
                        "type": "text",
                        "x": 0,
                        "y": 0,
                        "width": 100,
                        "height": 50,
                        "text": f"Secret Project {tc} bid",
                    }
                ],
            },
        ),
        200,
    )

    pending_pre = ok(_upload(s, room, alice, name="still_waiting.pdf", text_pending=True), 201)

    many_chunks = [{"page": i + 1, "text": f"Clean page {i + 1}"} for i in range(219)]
    many_chunks.append({"page": 220, "text": f"Hidden Project {tc} valuation in chunk 220"})
    big_doc = ok(_upload(s, room, alice, name="big_220.pdf", text="Clean page 1"), 201)
    cf.sql(
        "insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, ord, page, heading, text) values (%s, %s, %s, 1, 220, 220, '', %s)",
        f"chk_220_{mp['tag']}",
        big_doc["artifact_id"],
        room,
        f"Hidden Project {tc} valuation in chunk 220",
    )

    src_file = ok(_upload(s, room, alice, name="salary_source.pdf", text="Executive salary is 50M USD."), 201)
    t_cite = cf.task(room, alice)
    ok(
        s.post(
            f"/v1/tasks/{t_cite['task_id']}/reads",
            json={
                "server": "room_files",
                "items": [
                    {
                        "object_ref": src_file["artifact_id"],
                        "evidence": {"kind": "passage", "quote": "Executive salary is 50M USD."},
                    }
                ],
            },
        ),
        200,
    )
    ans_cite = ok(
        s.post(f"/v1/tasks/{t_cite['task_id']}/deliver", json={"body": {"text": "Summary complete."}}), 200
    )

    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}), 200)

    assert (
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": diag["artifact_id"]},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": pending_pre["artifact_id"]},
        ).status_code
        == 409
    )
    assert (
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": big_doc["artifact_id"]},
        ).status_code
        == 403
    )
    ok(
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_cite["message_id"]},
        ),
        200,
    )
    r_cite = s.get(
        "/v1/citations",
        params={
            "task_id": t_cite["task_id"],
            "server": "room_files",
            "object_ref": src_file["artifact_id"],
            "viewer": carol,
        },
    )
    assert r_cite.status_code == 404 or "Executive salary is 50M USD" not in r_cite.text

    q_up = ok(_upload(s, room, alice, name="deferred_secret.pdf", text_pending=True), 201)
    q_aid = q_up["artifact_id"]
    assert s.get(f"/v1/spaces/{room}/uploads/{q_aid}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/artifacts/{q_aid}", params={"viewer": carol}).status_code == 404
    assert all(
        a["artifact_id"] != q_aid
        for a in ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": carol}), 200)
    )
    t_sbx = cf.task(room, alice)
    assert s.get(f"/v1/artifacts/{q_aid}", params={"task_id": t_sbx["task_id"]}).status_code == 404
    ok(s.post(f"/v1/tasks/{t_sbx['task_id']}/status", json={"status": "cancelled"}), 200)
    assert s.get(f"/v1/spaces/{room}/uploads/{q_aid}", params={"viewer": alice}).status_code == 200


def test_versions_protection_labels_reuploads_and_connectors(mp):
    """Covers P2-C1, P2-C2, P2-C4, P2-M6, P2-M8, P2-M9, P2-M11, P2-M12, P2-M13."""
    cf, s, p, b = mp["cf"], mp["s"], mp["p"], mp["b"]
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
    room_ab = cf.space(alice, name="Ver AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="Ver AC", kind="private", members=[carol])

    base_up = ok(_upload(s, room_ac, alice, name="memo.docx", text="Clean draft v1"), 201)
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{base_up['artifact_id']}/versions",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/v2_{mp['tag']}.docx",
                "name": "memo.docx",
                "kind": "docx",
                "size_bytes": 100,
                "meta": {"raw_sha256": f"sha_v2_{mp['tag']}"},
                "chunks": [{"page": 1, "text": f"Updated v2 mentioning Project {tc} terms"}],
            },
        ).status_code
        == 403
    )

    body_txt = (
        f"Confidential financial projections for target company Alpha Corp {mp['tag']} "
        "with EBITDA 125M USD and leverage covenant 4.25x for Q4 closing."
    )
    ok(
        _upload(
            s,
            room_ab,
            alice,
            name="orig.pdf",
            text=body_txt,
            label_groups=[g_titan],
            sha=f"orig_sha_{mp['tag']}",
        ),
        201,
    )
    assert (
        _upload(
            s, room_ac, alice, name="reprinted.pdf", text=body_txt, sha=f"diff_sha_{mp['tag']}"
        ).status_code
        == 403
    )

    ok(
        s.post(
            "/v1/config/platform",
            json={
                "actor": admin,
                "reason": "allow General MIP",
                "unrestricted_sensitivity_labels": ["General"],
            },
        ),
        200,
    )
    try:
        ok(
            _upload(
                s,
                room_ac,
                alice,
                name="general.pdf",
                text="Normal memo",
                sensitivity_labels=["guid-gen|General"],
            ),
            201,
        )
        assert (
            _upload(
                s,
                room_ab,
                alice,
                name="encrypted.pdf",
                text="Blank",
                sensitivity_labels=["__conclave_unreadable_sensitivity_label__"],
            ).status_code
            == 403
        )
    finally:
        ok(
            s.post(
                "/v1/config/platform",
                json={"actor": admin, "reason": "clear General MIP", "unrestricted_sensitivity_labels": []},
            ),
            200,
        )

    srv_c = f"cls_{mp['tag']}"
    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_c,
                "display_name": "Unclassified",
                "url": "https://cls.example/mcp",
                "auth_type": "bearer_secret",
            },
        ).status_code
        == 400
    )
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_c,
                "display_name": "Classified",
                "url": "https://cls.example/mcp",
                "auth_type": "bearer_secret",
                "label_groups": [g_titan],
                "enabled": True,
            },
        ),
        200,
    )
    resaved = ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_c,
                "display_name": "Classified v2",
                "url": "https://cls.example/mcp",
                "auth_type": "bearer_secret",
                "enabled": True,
            },
        ),
        200,
    )
    assert resaved["label_groups"] == [g_titan]
    assert s.get(f"/v1/internal/connector-secrets/{srv_c}").status_code == 422
    t_del = cf.task(room_ab, alice)
    ok(s.delete(f"/v1/connectors/{srv_c}", params={"actor": admin}), 200)
    assert (
        s.post(
            f"/v1/tasks/{t_del['task_id']}/reads", json={"server": srv_c, "items": [{"object_ref": "x"}]}
        ).status_code
        == 403
    )
    ok(s.post(f"/v1/tasks/{t_del['task_id']}/status", json={"status": "cancelled"}), 200)

    srv_ro = f"ro_{mp['tag']}"
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_ro,
                "display_name": "RO OAuth",
                "url": "https://ro.example/mcp",
                "auth_type": "user_oauth",
                "access_mode": "read_only",
                "allow_shared_room_reads": True,
                "read_only_tools": ["search"],
                "enabled": True,
            },
        ),
        200,
    )
    try:
        ok(
            s.put(
                f"/v1/connectors/{srv_ro}/user-secret",
                json={"actor": alice, "token": "alice-ro-tok-1234567890"},
            ),
            200,
        )
        ok(
            s.put(
                f"/v1/connectors/{srv_ro}/user-secret", json={"actor": bob, "token": "bob-ro-tok-1234567890"}
            ),
            200,
        )
        t_ro = cf.task(room_ab, alice)
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_ro["task_id"], "tool": f"{srv_ro}.search"}
            ).status_code
            == 200
        )
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_ro["task_id"], "tool": f"{srv_ro}.delete_mail"}
            ).status_code
            == 403
        )
        ok(s.post(f"/v1/tasks/{t_ro['task_id']}/status", json={"status": "cancelled"}), 200)
    finally:
        s.delete(f"/v1/connectors/{srv_ro}", params={"actor": admin})

    assert (
        p.post(
            "/v1/labels:intern", json={"all_of": [g_titan], "any_of": [], "none_of": ["bogus_excl_group"]}
        ).status_code
        == 400
    )
