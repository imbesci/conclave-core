from __future__ import annotations

from tests.conftest import CoreFactory, ok
from tests.platform_tools.approvals.helpers import _register_full_lead


def test_promoted_tools_ask_on_the_server_and_leak_no_room_names(apps):
    """Regression suite for Pass 2 findings: H-1, H-5, H-6, H-7, H-8, M-1, M-2, M-3, L-5."""
    f = CoreFactory(apps, prefix="p2a")
    s, b = apps["session"], apps["broker"]
    role = _register_full_lead(s, f.uid("p2_lead"))

    grp_secret = f.group("secret_deal", "Secret Deal")
    admin = f.principal("admin", "Admin")
    comp = f.principal("comp", "Compliance", is_compliance=True)
    alice = f.principal("alice", "Alice", groups=[grp_secret])
    bob = f.principal("bob", "Bob")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    secret_lid = f.label([grp_secret])
    alice_ps = f.space(alice, kind="personal", name="Alice Solo")
    alice_secret_room = f.space(alice, kind="private", name="Project Orion Secret")
    shared = f.space(alice, [bob], kind="private", name="Alice Bob Room")
    comp_ps = f.space(comp, kind="personal", name="Comp Solo")

    t_alice = f.task(alice_ps, alice, role=role)
    tid = t_alice["task_id"]
    t_shared = f.task(shared, alice, role=role)
    stid = t_shared["task_id"]
    t_comp = f.task(comp_ps, comp, role=role)
    ctid = t_comp["task_id"]

    ta = {r["tool"]: r for r in ok(s.get("/v1/tool-approvals", params={"viewer": admin}))}
    assert "digest.mark" in ta and ta["digest.mark"]["default_mode"] == "required"

    ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": "artifacts.create", "mode": "required"},
                    {"tool": "room_files.search", "mode": "required"},
                    {"tool": "monitors.list", "mode": "required"},
                    {"tool": "store1.search", "mode": "required"},
                ],
            },
        )
    )
    try:
        assert (
            s.post(
                f"/v1/tasks/{tid}/artifacts", json={"render_mode": "markdown", "title": "A", "content": "hi"}
            ).status_code
            == 403
        )
        assert s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "x"}).status_code == 403
        assert s.get(f"/v1/tasks/{tid}/monitors").status_code == 403

        s_chk = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "store1.search", "args": {"query": "Acme"}, "call_id": "mc_1"},
            )
        )
        assert s_chk["status"] == "approval_required"
        ok(
            s.post(
                f"/v1/approvals/{s_chk['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        assert (
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "store1.search",
                    "approval_id": s_chk["approval_id"],
                    "call_id": "mc_1",
                },
            ).status_code
            == 403
        )
        assert (
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "store1.search",
                    "approval_id": s_chk["approval_id"],
                    "call_id": "mc_1",
                    "args": {"query": "Other"},
                },
            ).status_code
            == 403
        )
        assert (
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "store1.search",
                    "approval_id": s_chk["approval_id"],
                    "call_id": "mc_2",
                    "args": {"query": "Acme"},
                },
            ).status_code
            == 403
        )
        ok(
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "store1.search",
                    "approval_id": s_chk["approval_id"],
                    "call_id": "mc_1",
                    "args": {"query": "Acme"},
                },
            )
        )
    finally:
        ok(
            s.post(
                "/v1/tool-approvals/batch",
                json={
                    "actor": admin,
                    "changes": [
                        {"tool": t, "mode": "default"}
                        for t in ("artifacts.create", "room_files.search", "monitors.list", "store1.search")
                    ],
                },
            )
        )

    art_g = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('gdoc')}.pdf",
                "name": "g_doc.pdf",
                "kind": "pdf",
                "size_bytes": 12,
                "post_message": False,
                "chunks": [{"page": 1, "text": "Issuer is Acme Corp."}],
                "page_count": 1,
                "meta": {"raw_sha256": f.uid("sha")},
            },
        )
    )
    grid = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/grids",
            json={
                "created_by": alice,
                "title": "Test Grid",
                "questions": [{"title": "Issuer", "question": "Who is the issuer?"}],
                "artifact_ids": [art_g["artifact_id"]],
            },
        ),
    )
    gid = grid["grid_id"]
    ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": t, "mode": "none"}
                    for t in (
                        "grids.add_columns",
                        "grids.add_files",
                        "grids.rerun",
                        "monitors.update",
                        "conclave.create_room",
                    )
                ],
            },
        )
    )
    try:
        ok(
            s.post(
                f"/v1/tasks/{tid}/reads",
                json={"server": "docs", "items": [{"object_ref": "sec_1", "label_id": secret_lid}]},
            )
        )
        col_res = ok(
            s.post(
                f"/v1/tasks/{tid}/grids/{gid}/add-columns",
                json={
                    "questions": [{"title": "Secret Q", "question": "What is the deal price?"}],
                    "call_id": "gc_1",
                },
            )
        )
        assert col_res["column_ids"]
        col_row = f.sql("select label_ids from grid_column where column_id = %s", col_res["column_ids"][0])[0]
        assert secret_lid in (col_row["label_ids"] or [])

        rr = ok(s.post(f"/v1/tasks/{tid}/grids/{gid}/rerun", json={"only": "all", "call_id": "gr_1"}))
        assert rr["grid_id"] == gid

        assert (
            s.post(
                f"/v1/tasks/{tid}/conclave/create-room",
                json={"name": "Secret Deal Room", "members": [bob], "call_id": "cr_sec1"},
            ).status_code
            == 403
        )

        mon_shared = ok(
            s.post(
                f"/v1/spaces/{shared}/monitors",
                json={
                    "created_by": alice,
                    "name": "Shared Mon",
                    "subjects": ["Acme"],
                    "figures": [{"name": "EBITDA"}],
                    "conditions": [{"type": "above", "limit": "10"}],
                    "schedule": {"every": "weekday", "time": "08:00"},
                    "daily_limit": 12,
                },
            ),
            201,
        )
        assert (
            s.post(
                f"/v1/tasks/{tid}/monitors/{mon_shared['monitor_id']}/update",
                json={"name": "Leaked Secret Name", "call_id": "mu_sec1"},
            ).status_code
            == 403
        )

        mon_priv = ok(
            s.post(
                f"/v1/spaces/{alice_secret_room}/monitors",
                json={
                    "created_by": alice,
                    "name": "Orion Secret Watch",
                    "subjects": ["Orion"],
                    "figures": [{"name": "EV"}],
                    "conditions": [{"type": "above", "limit": "5"}],
                    "schedule": {"every": "weekday", "time": "08:00"},
                    "daily_limit": 12,
                },
            ),
            201,
        )
        upd_from_shared = ok(
            s.post(
                f"/v1/tasks/{stid}/monitors/{mon_priv['monitor_id']}/update",
                json={"daily_limit": 20, "call_id": "mu_sh1"},
            )
        )
        assert "Orion Secret Watch" not in str(upd_from_shared)
    finally:
        ok(
            s.post(
                "/v1/tool-approvals/batch",
                json={
                    "actor": admin,
                    "changes": [
                        {"tool": t, "mode": "default"}
                        for t in (
                            "grids.add_columns",
                            "grids.add_files",
                            "grids.rerun",
                            "monitors.update",
                            "conclave.create_room",
                        )
                    ],
                },
            )
        )

    assert (
        s.post(
            f"/v1/tasks/{stid}/conclave/check-invite",
            json={"candidate": bob, "room": alice_secret_room},
        ).status_code
        == 403
    )

    wc_chk = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": ctid,
                "tool": "compliance.propose_request",
                "args": {
                    "kind": "wall_crossing",
                    "principal_id": bob,
                    "space_id": alice_secret_room,
                    "purpose": "Conflict review",
                    "duration_hours": 12,
                },
                "call_id": "wc_m2",
            },
        )
    )
    assert wc_chk["status"] == "approval_required"
    apr_wc = ok(s.get(f"/v1/approvals/{wc_chk['approval_id']}"))
    assert "Project Orion Secret" not in str(apr_wc["summary"])
    ok(s.post(f"/v1/approvals/{wc_chk['approval_id']}/decide", json={"allow": True, "principal_id": comp}))
    ok(
        s.post(
            f"/v1/tasks/{ctid}/compliance/propose-request",
            json={
                "kind": "wall_crossing",
                "principal_id": bob,
                "space_id": alice_secret_room,
                "purpose": "Conflict review",
                "duration_hours": 12,
                "call_id": "wc_m2",
            },
        )
    )
    wc_list = ok(s.get("/v1/wall-crossings", params={"viewer": comp}))
    assert all("Project Orion Secret" not in str(w.get("space_name") or "") for w in wc_list)

    ok(s.put("/v1/tool-approvals/actions.email_send", json={"actor": admin, "mode": "none"}))
    t_m3 = f.task(alice_ps, alice, role=role)
    m3_args = {"to": [bob], "subject": "M3 Check", "body": "Testing M3"}
    from session_svc.approvals.policy_matching import _args_digest
    from session_svc.config.tool_arguments import canonical_tool_args

    m3_digest = _args_digest(canonical_tool_args("actions.email_send", m3_args))
    try:
        auto_apr = ok(
            s.post(
                "/v1/approvals",
                json={
                    "task_id": t_m3["task_id"],
                    "tool": "actions.email_send",
                    "args_digest": m3_digest,
                    "summary": {"action": "Send email", "args": m3_args},
                },
            )
        )
        assert auto_apr["status"] == "approved"
    finally:
        ok(s.delete("/v1/tool-approvals/actions.email_send", params={"actor": admin}))
    re_apr = ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t_m3["task_id"],
                "tool": "actions.email_send",
                "args_digest": m3_digest,
                "summary": {"action": "Send email", "args": m3_args},
            },
        )
    )
    assert re_apr["status"] == "pending"
    assert re_apr["stages"] and re_apr["stages"][0]["status"] == "pending"

    from conclave_contracts import tool_matches
    from session_svc.agents.agent_tools_api import AGENT_TOOLS_MANIFEST
    from session_svc.features.catalog import FEATURE_CATALOG

    mapped_patterns = [p for spec in FEATURE_CATALOG for p in spec.tool_patterns]
    always_on_prefixes = (
        "conclave.",
        "admin.",
        "compliance.",
        "artifacts.",
        "room_files.",
        "diffs.",
        "notifications.",
        "history.",
        "store1.",
        "docs.",
        "crm.",
    )
    unmapped = [
        t["name"]
        for t in AGENT_TOOLS_MANIFEST
        if not any(tool_matches(p, t["name"]) for p in mapped_patterns)
        and not t["name"].startswith(always_on_prefixes)
    ]
    assert not unmapped, f"Unmapped agent tools missing from FEATURE_CATALOG: {unmapped}"
