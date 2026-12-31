from __future__ import annotations

import uuid

from session_svc.features.evaluation import ensure_feature_catalog

from tests.conftest import CoreFactory, ok
from tests.files.handoff.helpers import _ensure_lead_role, _setup_role, _upload_file


def test_clones_keep_their_origins_rules_checks_and_marks(apps, tmp_path):
    """Comprehensive regression suite covering every High, Medium, and Low finding from the Opus 5.6 audit."""
    from session_svc.platform_tools.making.proposing import canonical
    from session_svc.spaces.membership.acting_for import rooms_behind

    f = CoreFactory(apps, prefix="au4")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_desk = f.group("desk")
    g_deal = f.group("deal")
    alice = f.principal("alice", groups=[g_desk, g_deal])
    bob = f.principal("bob", groups=[g_desk])
    comp = f.principal("comp", groups=[g_desk, g_deal])
    f.role(comp, "compliance_admin")
    admin = f.principal("admin", groups=[g_desk])
    f.role(admin, "platform_admin")

    sp_origin = f.space(alice, name="Origin Room", kind="private")
    sp_mid = f.space(alice, name="Mid Solo Room", kind="private")
    sp_shared = f.space(alice, [bob], name="Shared Team", kind="private")
    sp_priv = f.space(alice, name="Alice Solo", kind="personal")

    assert canonical("conclave.start_session", {"title": "T", "brief": "B"}) == {"title": "T", "brief": "B"}
    assert canonical("conclave.start_session", {"title": "T", "brief": "B", "files": []}) == {
        "title": "T",
        "brief": "B",
    }
    assert canonical("conclave.start_session", {"title": "T", "brief": "B", "files": ["art_1"]}) == {
        "title": "T",
        "brief": "B",
        "files": ["art_1"],
    }

    rule = ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "system",
                "name": f"Origin Rule {uuid.uuid4().hex[:6]}",
                "owner_tier": "compliance",
                "tool_pattern": "conclave.*",
                "stages": [{"role": "compliance"}],
            },
        )
    )["policy_id"]
    f.sql("update approval_policy set space_id = %s where policy_id = %s", sp_origin, rule)
    try:
        orig_file = _upload_file(
            s,
            sp_origin,
            alice,
            "origin.xlsx",
            "Revenue $80m",
            kind="xlsx",
            meta={"raw_sha256": "abc123sha", "import_idempotency_key": "idem_secret_key"},
            tmp_path=tmp_path,
        )
        t_orig = f.task(sp_origin, alice, role=role)["task_id"]
        s_args = {"title": "Handoff Session", "brief": "Work on origin", "files": [orig_file["artifact_id"]]}
        g1 = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": t_orig, "tool": "conclave.start_session", "args": s_args, "call_id": "h1_s"},
            )
        )
        assert [st["role"] for st in g1["stages"]] == ["requester", "compliance"]
        ok(s.post(f"/v1/approvals/{g1['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ok(s.post(f"/v1/approvals/{g1['approval_id']}/decide", json={"principal_id": comp, "allow": True}))
        out1 = ok(s.post(f"/v1/tasks/{t_orig}/conclave/start-session", json={**s_args, "call_id": "h1_s"}))
        assert "space_id" not in out1 and "attached_files" not in out1
        new_sp = out1["link"].rpartition("/")[2]
        clone1_id = f.sql("select artifact_id from artifact where space_id = %s", new_sp)[0]["artifact_id"]

        ev_rows = f.sql(
            "select kind, space_id from domain_event where ref_id = %s and kind = 'file.text_ready'",
            clone1_id,
        )
        assert len(ev_rows) >= 1 and ev_rows[0]["space_id"] == new_sp

        clone1_meta = f.sql("select meta from artifact where artifact_id = %s", clone1_id)[0]["meta"]
        assert "import_idempotency_key" not in clone1_meta
        assert "copied_from_space_id" not in clone1_meta
        assert "copied_from_artifact_id" not in clone1_meta

        t_second = f.task(new_sp, alice, role=role)["task_id"]
        with f.tx() as conn:
            assert sp_origin in rooms_behind(conn, things=[clone1_id])
        c2_args = {"item": clone1_id, "room": sp_mid}
        g2 = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": t_second,
                    "tool": "conclave.copy_to_room",
                    "args": c2_args,
                    "call_id": "h1_c2",
                },
            )
        )
        assert [st["role"] for st in g2["stages"]] == ["requester", "compliance"]
        ok(s.post(f"/v1/approvals/{g2['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ok(s.post(f"/v1/approvals/{g2['approval_id']}/decide", json={"principal_id": comp, "allow": True}))
        out2 = ok(s.post(f"/v1/tasks/{t_second}/conclave/copy-to-room", json={**c2_args, "call_id": "h1_c2"}))
        clone2_id = out2["artifact_id"]

        with f.tx() as conn:
            assert sp_origin in rooms_behind(conn, things=[clone2_id])

        f_l2_1 = _upload_file(
            s, sp_priv, alice, "first_l2.xlsx", "First sheet", kind="xlsx", tmp_path=tmp_path
        )
        f_l2_2 = _upload_file(
            s, sp_priv, alice, "second_l2.xlsx", "Second sheet", kind="xlsx", tmp_path=tmp_path
        )
        t_priv_l2 = f.task(sp_priv, alice, role=role)["task_id"]
        l2_args = {
            "title": "L2 Replay Session",
            "brief": "Start with one file",
            "files": [f_l2_1["artifact_id"]],
        }
        g_l2 = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": t_priv_l2,
                    "tool": "conclave.start_session",
                    "args": l2_args,
                    "call_id": "l2_st",
                },
            )
        )
        ok(s.post(f"/v1/approvals/{g_l2['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        l2_out = ok(
            s.post(f"/v1/tasks/{t_priv_l2}/conclave/start-session", json={**l2_args, "call_id": "l2_st"})
        )
        assert len(l2_out["attached_files"]) == 1
        cp_extra = {"item": f_l2_2["artifact_id"], "room": l2_out["space_id"]}
        ge = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": t_priv_l2,
                    "tool": "conclave.copy_to_room",
                    "args": cp_extra,
                    "call_id": "l2_cp",
                },
            )
        )
        ok(s.post(f"/v1/approvals/{ge['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ok(s.post(f"/v1/tasks/{t_priv_l2}/conclave/copy-to-room", json={**cp_extra, "call_id": "l2_cp"}))
        replayed = ok(
            s.post(f"/v1/tasks/{t_priv_l2}/conclave/start-session", json={**l2_args, "call_id": "l2_st"})
        )
        assert replayed == l2_out and len(replayed["attached_files"]) == 1

        f.sql(
            "update agent_launch set status = 'cancelled' where space_id in (%s, %s)",
            new_sp,
            l2_out["space_id"],
        )
    finally:
        f.sql("delete from approval_policy where policy_id = %s", rule)

    sp_ver = f.space(alice, name="Verified Room", kind="private")
    f.sql(
        "update space set verification_mode = 'required', verification_changed_by = %s where space_id = %s",
        alice,
        sp_ver,
    )
    with f.tx() as conn:
        ensure_feature_catalog(conn)
    orig_ver_enabled = f.sql(
        "select default_enabled from feature_flag where feature_key = 'verification.answers'"
    )[0]["default_enabled"]
    f.sql("update feature_flag set default_enabled = true where feature_key = 'verification.answers'")
    try:
        t_ver = f.task(sp_ver, alice, role=role)["task_id"]
        agent_memo = ok(
            s.post(
                f"/v1/tasks/{t_ver}/artifacts",
                json={
                    "title": "Unverified Memo",
                    "name": "memo.md",
                    "render_mode": "markdown",
                    "content": "Unchecked figures: $99m",
                },
            ),
            201,
        )
        g_ver = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": t_ver,
                    "tool": "conclave.copy_to_room",
                    "args": {"item": agent_memo["artifact_id"], "room": sp_shared},
                    "call_id": "h2_blk",
                },
            )
        )
        assert g_ver["status"] == "declined" and "verification" in g_ver["reason"].lower()

        gs_ver = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": t_ver,
                    "tool": "conclave.start_session",
                    "args": {"title": "From Verified", "brief": "Continue work"},
                    "call_id": "h2_st",
                },
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{gs_ver['approval_id']}/decide", json={"principal_id": alice, "allow": True}
            )
        )
        ver_out = ok(
            s.post(
                f"/v1/tasks/{t_ver}/conclave/start-session",
                json={"title": "From Verified", "brief": "Continue work", "call_id": "h2_st"},
            )
        )
        ver_sp = ver_out["link"].rpartition("/")[2]
        assert (
            f.sql("select verification_mode from space where space_id = %s", ver_sp)[0]["verification_mode"]
            == "required"
        )
        f.sql("update agent_launch set status = 'cancelled' where space_id = %s", ver_sp)
    finally:
        f.sql(
            "update feature_flag set default_enabled = %s where feature_key = 'verification.answers'",
            orig_ver_enabled,
        )

    t_priv = f.task(sp_priv, alice, role=role)["task_id"]
    p_bin = tmp_path / "sandbox_export.xlsx"
    p_bin.write_bytes(b"PK\x03\x04dummy")
    unscreened_art = ok(
        s.post(
            "/v1/artifacts",
            json={
                "space_id": sp_priv,
                "epoch": 1,
                "task_id": t_priv,
                "label_ids": [],
                "uri": f"file://{p_bin}",
                "title": "Sandbox Export",
                "name": "sandbox_export.xlsx",
                "kind": "xlsx",
                "render_mode": "xlsx",
                "size_bytes": len(p_bin.read_bytes()),
            },
        )
    )
    g_h3_blk = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_priv,
                "tool": "conclave.copy_to_room",
                "args": {"item": unscreened_art["artifact_id"], "room": sp_shared},
                "call_id": "h3_blk",
            },
        )
    )
    assert g_h3_blk["status"] == "declined" and "screened" in g_h3_blk["reason"].lower()

    g_h3_solo = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_priv,
                "tool": "conclave.start_session",
                "args": {
                    "title": "Solo Unscreened",
                    "brief": "Use export",
                    "files": [unscreened_art["artifact_id"]],
                },
                "call_id": "h3_solo",
            },
        )
    )
    ok(
        s.post(
            f"/v1/approvals/{g_h3_solo['approval_id']}/decide", json={"principal_id": alice, "allow": True}
        )
    )
    h3_out = ok(
        s.post(
            f"/v1/tasks/{t_priv}/conclave/start-session",
            json={
                "title": "Solo Unscreened",
                "brief": "Use export",
                "files": [unscreened_art["artifact_id"]],
                "call_id": "h3_solo",
            },
        )
    )
    solo_clone_id = h3_out["attached_files"][0]["artifact_id"]
    sc_row = f.sql(
        "select uploaded_by, origin_is_agent, unscreened_copy from artifact where artifact_id = %s",
        solo_clone_id,
    )[0]
    assert (
        sc_row["uploaded_by"] is None
        and sc_row["origin_is_agent"] is True
        and sc_row["unscreened_copy"] is True
    )
    t_solo2 = f.task(h3_out["space_id"], alice, role=role)["task_id"]
    g_h3_later = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_solo2,
                "tool": "conclave.copy_to_room",
                "args": {"item": solo_clone_id, "room": sp_shared},
                "call_id": "h3_later",
            },
        )
    )
    assert g_h3_later["status"] == "declined" and "screened" in g_h3_later["reason"].lower()
    f.sql("update agent_launch set status = 'cancelled' where space_id = %s", h3_out["space_id"])

    diag = ok(s.post(f"/v1/spaces/{sp_priv}/diagrams", json={"created_by": alice, "title": "NR Diag"}), 201)
    f.sql(
        "update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s",
        diag["diagram_id"],
    )
    g_m7_diag = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_priv,
                "tool": "conclave.start_session",
                "args": {"title": "NR Diag", "brief": "Use diag", "files": [diag["diagram_id"]]},
                "call_id": "m7_d",
            },
        )
    )
    assert g_m7_diag["status"] == "declined" and "no-reshare" in g_m7_diag["reason"].lower()

    nr_src = _upload_file(
        s,
        sp_priv,
        alice,
        "nr_orig.txt",
        "same secret body",
        kind="text",
        meta={"raw_sha256": "dup_nr_hash_1"},
        tmp_path=tmp_path,
    )
    dup_src = _upload_file(
        s,
        sp_mid,
        alice,
        "dup_copy.txt",
        "same secret body",
        kind="text",
        meta={"raw_sha256": "dup_nr_hash_1"},
        tmp_path=tmp_path,
    )
    f.sql(
        "update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s",
        nr_src["artifact_id"],
    )
    g_m7_hash = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_priv,
                "tool": "conclave.copy_to_room",
                "args": {"item": dup_src["artifact_id"], "room": sp_shared},
                "call_id": "m7_h",
            },
        )
    )
    assert g_m7_hash["status"] == "declined" and "no-reshare" in g_m7_hash["reason"].lower()

    bnd = ok(
        s.post(
            "/v1/channel-bindings",
            json={
                "actor": alice,
                "space_id": sp_shared,
                "provider": "teams",
                "external_channel_id": f"ext_{uuid.uuid4().hex[:8]}",
                "external_channel_name": "Shared Teams",
                "webhook_url": "",
            },
        )
    )
    t_sh = f.task(sp_shared, alice, role=role)["task_id"]
    grp_teams = ok(s.post(f"/v1/tasks/{t_sh}/conclave/list-groups", json={}))
    assert grp_teams["groups"] == []
    ch_before = ok(s.get(f"/v1/tasks/{t_sh}/conclave/list-channels"))
    assert ch_before["count"] == 1 and ch_before["channels"][0]["binding_id"] == bnd["binding_id"]
    assert (
        f.sql(
            "select count(*)::int as n from read_log where task_id = %s and object_ref = %s",
            t_sh,
            f"channels:{sp_shared}",
        )[0]["n"]
        >= 1
    )
    with f.tx() as conn:
        ensure_feature_catalog(conn)
    ok(
        s.post(
            "/v1/features/microsoft_teams/kill", json={"actor": admin, "killed": True, "reason": "l1 test"}
        )
    )
    try:
        ch_killed = ok(s.get(f"/v1/tasks/{t_sh}/conclave/list-channels"))
        assert ch_killed["count"] == 0
    finally:
        ok(
            s.post(
                "/v1/features/microsoft_teams/kill", json={"actor": admin, "killed": False, "reason": "reset"}
            )
        )

    ntf_id = f"ntf_{uuid.uuid4().hex[:10]}"
    f.sql(
        """insert into notification (notification_id, principal_id, kind, severity, title, body, link, space_id, label_ids)
           values (%s, %s, 'mention', 'info', 'Room Origin Alert', 'Check origin', %s, %s, '{}')""",
        ntf_id,
        alice,
        f"/spaces/{sp_origin}",
        sp_origin,
    )
    t_ntf = f.task(sp_priv, alice, role=role)["task_id"]
    ok(s.get(f"/v1/tasks/{t_ntf}/notifications"))
    rl = f.sql("select evidence from read_log where task_id = %s and object_ref = %s", t_ntf, ntf_id)
    assert rl and rl[0]["evidence"].get("from_space") == sp_origin
    ok(s.post("/v1/features/platform_tools/kill", json={"actor": admin, "killed": True, "reason": "l8 test"}))
    try:
        assert s.get(f"/v1/tasks/{t_ntf}/notifications").status_code == 403
    finally:
        ok(
            s.post(
                "/v1/features/platform_tools/kill", json={"actor": admin, "killed": False, "reason": "reset"}
            )
        )

    priv_clean = _upload_file(
        s, sp_priv, alice, "clean_from_priv.txt", "Safe content", kind="text", tmp_path=tmp_path
    )
    priv_pending = _upload_file(
        s, sp_priv, alice, "priv_pending.txt", "Pending", kind="text", tmp_path=tmp_path
    )
    f.sql(
        "update artifact set classification_state = 'pending' where artifact_id = %s",
        priv_pending["artifact_id"],
    )
    g_l4 = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_sh,
                "tool": "conclave.copy_to_room",
                "args": {"item": priv_pending["artifact_id"], "room": sp_shared},
                "call_id": "l4_p",
            },
        )
    )
    assert g_l4["status"] == "declined" and "no calculator or diagram" in g_l4["reason"].lower()

    g_l3 = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_sh,
                "tool": "conclave.copy_to_room",
                "args": {"item": priv_clean["artifact_id"], "room": sp_shared},
                "call_id": "l3_sh",
            },
        )
    )
    ok(s.post(f"/v1/approvals/{g_l3['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    out_l3 = ok(
        s.post(
            f"/v1/tasks/{t_sh}/conclave/copy-to-room",
            json={"item": priv_clean["artifact_id"], "room": sp_shared, "call_id": "l3_sh"},
        )
    )
    assert "source_artifact_id" not in out_l3 and "source_space_id" not in out_l3

    shared_slug = f"dup-{uuid.uuid4().hex[:6]}"
    g_sk = ok(
        s.post(
            "/v1/skills",
            json={
                "actor": admin,
                "slug": shared_slug,
                "scope": "global",
                "name": "Global Skill",
                "instructions": "Global",
                "enabled": True,
            },
        ),
        201,
    )
    ok(
        s.post(
            "/v1/skills",
            json={
                "actor": alice,
                "slug": shared_slug,
                "scope": "personal",
                "name": "Personal Override",
                "instructions": "Personal",
                "enabled": True,
            },
        ),
        201,
    )
    sk_glob = ok(s.get(f"/v1/tasks/{t_priv}/skills/list", params={"scope": "global", "q": shared_slug}))
    assert any(x["skill_id"] == g_sk["skill_id"] for x in sk_glob["skills"])

    carol = f.principal("carol", groups=[g_desk])
    sp_join = f.space(alice, [bob], name="Join Check Room", kind="private")
    g_join = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_priv,
                "tool": "conclave.copy_to_room",
                "args": {"item": priv_clean["artifact_id"], "room": sp_join},
                "call_id": "join_blk",
            },
        )
    )
    ok(s.post(f"/v1/approvals/{g_join['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    ok(s.post(f"/v1/spaces/{sp_join}/members", json={"added_by": alice, "principal_id": carol}))
    r_join = s.post(
        f"/v1/tasks/{t_priv}/conclave/copy-to-room",
        json={"item": priv_clean["artifact_id"], "room": sp_join, "call_id": "join_blk"},
    )
    assert r_join.status_code == 409

    long_q = "Please verify " + ("detail " * 80)
    g_row = ok(
        s.post(
            f"/v1/spaces/{sp_priv}/grids",
            json={
                "created_by": alice,
                "title": "L9 Budget Grid",
                "questions": [{"title": "Revenue", "question": long_q, "answer_type": "text"}],
                "artifact_ids": [priv_clean["artifact_id"]],
            },
        ),
        201,
    )
    gr = ok(s.post(f"/v1/tasks/{t_priv}/grids/read", json={"grid_id": g_row["grid_id"]}))
    assert gr["columns"] and "question" not in gr["columns"][0] and gr["columns"][0]["title"] == "Revenue"
    ok(s.post(f"/v1/grids/{g_row['grid_id']}/stop", json={"actor": alice}))
    f.sql("update agent_launch set status = 'cancelled' where space_id = %s", sp_priv)
