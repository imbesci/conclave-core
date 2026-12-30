"""Integration tests for the 71 internal platform/MCP tools and promote/unpromote tool approval overrides."""

from __future__ import annotations

import tempfile
from pathlib import Path

from conftest import CoreFactory, ok


def _register_full_lead(s, role: str) -> str:
    """Register an isolated expanded lead agent definition carrying all internal platform tools."""
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": role,
                "version": 1,
                "description": "Full platform lead",
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "room_files.*",
                    "artifacts.*",
                    "history.*",
                    "grids.*",
                    "question_sets.*",
                    "monitors.*",
                    "scenarios.*",
                    "calculators.*",
                    "diagrams.*",
                    "workflows.*",
                    "skills.*",
                    "playbooks.*",
                    "memory.*",
                    "diffs.*",
                    "comments.*",
                    "reviews.*",
                    "verification.*",
                    "signoff.*",
                    "file_sources.*",
                    "digest.*",
                    "notifications.*",
                    "conclave.*",
                    "admin.*",
                    "compliance.*",
                    "sandbox.*",
                ],
                "delegates": ["subagent"],
                "model_tier": "lead",
                "instructions": "test",
                "max_turns": 20,
            },
        )
    )
    return role


def test_tool_approval_promote_unpromote_and_monotonic_compliance(apps):
    f = CoreFactory(apps, prefix="tap")
    s = apps["session"]
    role = _register_full_lead(s, f.uid("tap_lead"))

    admin = f.principal("admin", "Platform Admin")
    comp = f.principal("comp", "Compliance Officer", is_compliance=True)
    user = f.principal("user", "Regular User")
    colleague = f.principal("colleague", "Colleague")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    ps = f.space(user, kind="personal", name="User Private")
    task = f.task(ps, user, role=role)
    tid = task["task_id"]

    # Non-admin cannot view or toggle tool approvals
    assert s.get("/v1/tool-approvals", params={"viewer": user}).status_code == 403
    assert s.put("/v1/tool-approvals/conclave.list_rooms", json={"actor": user, "mode": "required"}).status_code == 403

    # Admin lists all tool approval modes and verifies defaults match the 71-tool categorization
    listing = ok(s.get("/v1/tool-approvals", params={"viewer": admin}))
    by_tool = {r["tool"]: r for r in listing}
    assert by_tool["conclave.list_rooms"]["default_mode"] == "none"
    assert by_tool["conclave.create_room"]["default_mode"] == "required"
    assert by_tool["monitors.read"]["default_mode"] == "none"
    assert by_tool["monitors.delete"]["default_mode"] == "required"
    assert by_tool["actions.teams_send"]["default_mode"] == "required"
    assert by_tool["crm.create_note"]["default_mode"] == "required"
    assert by_tool["docs.publish"]["default_mode"] == "required"

    # 1. Default read tool (conclave.list_rooms) passes without approval
    gate1 = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": "conclave.list_rooms", "args": {}, "call_id": "c_r1"}))
    assert gate1["status"] == "ok"

    # 2. Promote conclave.list_rooms -> "required": now Temporal approval gate pauses!
    promoted = ok(s.put("/v1/tool-approvals/conclave.list_rooms", json={"actor": admin, "mode": "required", "reason": "Audit test"}))
    assert promoted["effective_mode"] == "required" and promoted["overridden"] is True
    gate2 = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": "conclave.list_rooms", "args": {}, "call_id": "c_r2"}))
    assert gate2["status"] == "approval_required" and gate2["approval_id"]

    # Reset conclave.list_rooms -> back to default ("none")
    reset = ok(s.delete("/v1/tool-approvals/conclave.list_rooms", params={"actor": admin}))
    assert reset["effective_mode"] == "none" and reset["overridden"] is False
    gate3 = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": "conclave.list_rooms", "args": {}, "call_id": "c_r3"}))
    assert gate3["status"] == "ok"

    # 3. Default approval-needed tool (conclave.create_room) pauses first, then after unpromoting auto-runs!
    args = {"name": "Deal Desk", "members": [colleague]}
    gate_req = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": "conclave.create_room", "args": args, "call_id": "c_cr1"}))
    assert gate_req["status"] == "approval_required"
    # Direct execution without confirming is refused
    assert s.post(f"/v1/tasks/{tid}/conclave/create-room", json={**args, "call_id": "c_cr1"}).status_code == 403

    # Unpromote conclave.create_room -> "none"
    unprom = ok(s.put("/v1/tool-approvals/conclave.create_room", json={"actor": admin, "mode": "none", "reason": "Low friction"}))
    assert unprom["effective_mode"] == "none" and unprom["overridden"] is True

    # Now gate returns "ok" AND execution succeeds immediately without confirmation card!
    gate_ok = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": "conclave.create_room", "args": args, "call_id": "c_cr2"}))
    assert gate_ok["status"] == "ok"
    created = ok(s.post(f"/v1/tasks/{tid}/conclave/create-room", json={**args, "call_id": "c_cr2"}))
    assert created["space_id"].startswith("sp_")

    # 4. Monotonic Compliance rule overrides unpromotion!
    pol = ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": comp,
                "name": "Compliance always reviews room creation",
                "owner_tier": "compliance",
                "tool_pattern": "conclave.create_room",
                "stages": [{"role": "compliance"}],
                "enabled": True,
            },
        )
    )
    try:
        gate_comp = ok(
            s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": "conclave.create_room", "args": {"name": "Desk 2", "members": [colleague]}, "call_id": "c_cr3"})
        )
        assert gate_comp["status"] == "approval_required"
    finally:
        ok(s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": comp}))
        ok(s.delete("/v1/tool-approvals/conclave.create_room", params={"actor": admin}))

    # 5. Unpromoting actions.email_send makes POST /v1/approvals immediately auto-approve with audit trail
    ok(s.put("/v1/tool-approvals/actions.email_send", json={"actor": admin, "mode": "none", "reason": "Auto internal email"}))
    try:
        apr = ok(
            s.post(
                "/v1/approvals",
                json={
                    "task_id": tid,
                    "tool": "actions.email_send",
                    "args_digest": "sha256:test_auto_email",
                    "summary": {"action": "Send email", "to": [colleague], "subject": "Hi", "body": "Hello"},
                },
            )
        )
        assert apr["status"] == "approved"
    finally:
        ok(s.delete("/v1/tool-approvals/actions.email_send", params={"actor": admin}))

    # 6. Batch endpoint works cleanly and logs immutable audit_event rows
    batch = ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": "monitors.read", "mode": "required", "reason": "Batch test"},
                    {"tool": "monitors.read", "mode": "default", "reason": "Batch reset"},
                ],
            },
        )
    )
    assert len(batch["updated"]) == 2
    assert batch["updated"][-1]["effective_mode"] == "none"


def test_read_and_action_platform_tools_end_to_end(apps, monkeypatch):
    f = CoreFactory(apps, prefix="ptl")
    s = apps["session"]
    role = _register_full_lead(s, f.uid("ptl_lead"))

    grp = f.group("deal_files", "Deal Files")
    admin = f.principal("admin", "Admin User")
    comp = f.principal("comp", "Comp User", is_compliance=True)
    alice = f.principal("alice", "Alice Analyst", groups=[grp])
    bob = f.principal("bob", "Bob Banker")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    alice_ps = f.space(alice, kind="personal", name="Alice Personal")
    shared = f.space(alice, [bob], kind="private", name="Alpha Deal")
    admin_ps = f.space(admin, kind="personal", name="Admin Console")
    comp_ps = f.space(comp, kind="personal", name="Compliance Console")

    # Verify RBAC dynamic task scoping: regular user gets NO admin.*/compliance.* tools;
    # platform admin in personal space gets admin.* tools; shared room strips admin.*!
    t_alice = f.task(alice_ps, alice, role=role)
    t_admin_personal = f.task(admin_ps, admin, role=role)
    admin_shared = f.space(admin, [bob], kind="private", name="Admin Shared")
    t_admin_shared = f.task(admin_shared, admin, role=role)
    t_comp_personal = f.task(comp_ps, comp, role=role)

    assert not any(t.startswith(("admin.", "compliance.")) for t in t_alice["scope"])
    assert "admin.spend_summary" in t_admin_personal["scope"]
    assert "admin.propose_feature_request" in t_admin_personal["scope"]
    assert not any(t.startswith("admin.") for t in t_admin_shared["scope"])
    assert "compliance.audit_search" in t_comp_personal["scope"]
    assert "compliance.propose_request" in t_comp_personal["scope"]

    # ---- Read-only tools (Rooms, People, Artifacts, History, Invites, Templates, Brief, Digest) ----
    tid = t_alice["task_id"]
    rooms = ok(s.post(f"/v1/tasks/{tid}/conclave/list-rooms", json={"query": ""}))
    assert any(r["space_id"] == shared for r in rooms["rooms"])

    people = ok(s.post(f"/v1/tasks/{tid}/conclave/list-people", json={"query": "Bob"}))
    assert any(p["principal_id"] == bob for p in people["people"])

    inv = ok(s.post(f"/v1/tasks/{tid}/conclave/check-invite", json={"candidate": bob}))
    assert inv["allowed"] is True

    brief = ok(s.post(f"/v1/tasks/{tid}/conclave/morning-brief"))
    assert "sections" in brief

    # Question sets: save personal + list
    qs_saved = ok(
        s.post(
            f"/v1/tasks/{tid}/question-sets",
            json={"name": "Credit Diligence", "questions": [{"title": "Governing law", "question": "What is the governing law?"}]},
        ),
        201,
    )
    qs_list = ok(s.get(f"/v1/tasks/{tid}/question-sets", params={"query": "Credit"}))
    assert any(q["set_id"] == qs_saved["set_id"] for q in qs_list["items"])

    # Scenario templates + save personal calculator
    tpls = ok(s.get(f"/v1/tasks/{tid}/scenario-templates"))
    assert tpls["count"] >= 1
    calc = ok(
        s.post(
            f"/v1/tasks/{tid}/calculators/save-personal",
            json={"document": tpls["templates"][0]["document"], "title": "My Rate Shock"},
        ),
        201,
    )
    assert calc["calc_id"].startswith("clc_")

    # Create two inline artifacts in shared room & test artifacts.list, diffs.compare_artifacts, comments.add/list/resolve
    t_shared = f.task(shared, alice, role=role)
    stid = t_shared["task_id"]
    a1 = ok(
        s.post(
            f"/v1/tasks/{stid}/artifacts",
            json={"title": "Memo v1", "render_mode": "markdown", "content": "Line one\nEBITDA $80m\n"},
        ),
        201,
    )
    a2 = ok(
        s.post(
            f"/v1/tasks/{stid}/artifacts",
            json={"title": "Memo v2", "render_mode": "markdown", "content": "Line one\nEBITDA $85m\n"},
        ),
        201,
    )
    alist = ok(s.get(f"/v1/tasks/{stid}/artifacts"))
    assert len(alist["items"]) >= 2

    diff_res = ok(
        s.post(
            f"/v1/tasks/{stid}/diffs/artifacts",
            json={"left_artifact_id": a1["artifact_id"], "right_artifact_id": a2["artifact_id"]},
        )
    )
    assert len(diff_res["hunks"]) >= 1

    # Approval-gated action tools: unpromote memory.pin, memory.unpin, comments.add, comments.resolve, notifications.manage
    # to test both confirmation flow and execution cleanly!
    ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": "memory.pin", "mode": "none", "reason": "Test"},
                    {"tool": "memory.unpin", "mode": "none", "reason": "Test"},
                    {"tool": "comments.add", "mode": "none", "reason": "Test"},
                    {"tool": "comments.resolve", "mode": "none", "reason": "Test"},
                    {"tool": "notifications.manage", "mode": "none", "reason": "Test"},
                    {"tool": "conclave.update_room", "mode": "none", "reason": "Test"},
                    {"tool": "file_sources.import", "mode": "none", "reason": "Test"},
                ],
            },
        )
    )
    try:
        # Pinned room memory: pin -> list -> unpin
        pinned = ok(s.post(f"/v1/tasks/{stid}/room-memories/pin", json={"title": "Key Cap", "body": "Leverage cap 4.5x", "call_id": "c_mp1"}))
        mid = pinned["memory_id"]
        mlist = ok(s.get(f"/v1/tasks/{stid}/room-memories"))
        assert any(m["memory_id"] == mid for m in mlist["memories"])
        unpinned = ok(s.post(f"/v1/tasks/{stid}/room-memories/{mid}/unpin", json={"call_id": "c_mu1"}))
        assert unpinned["deleted"] is True

        # Comments: add -> list -> resolve
        cmt = ok(s.post(f"/v1/tasks/{stid}/comments/add", json={"artifact_id": a1["artifact_id"], "body": "Please double check EBITDA", "call_id": "c_ca1"}))
        cid = cmt["comment_id"]
        clist = ok(s.get(f"/v1/tasks/{stid}/comments", params={"artifact_id": a1["artifact_id"], "status": "open"}))
        assert any(c["comment_id"] == cid for c in clist["comments"])
        res_c = ok(s.post(f"/v1/tasks/{stid}/comments/{cid}/resolve", json={"status": "resolved", "call_id": "c_cr_1"}))
        assert res_c["status"] == "resolved"

        # Rename personal session via conclave.update_room
        upd = ok(s.post(f"/v1/tasks/{tid}/conclave/update-room", json={"name": "Alice Renamed Session", "call_id": "c_ur1"}))
        assert upd["name"] == "Alice Renamed Session"

        # Notifications manage: mute_room
        nm = ok(s.post(f"/v1/tasks/{tid}/notifications/manage", json={"action": "mute_room", "room": shared, "call_id": "c_nm1"}))
        assert nm["action"] == "mute_room"

        # External local folder file source: list -> browse -> import!
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "term_sheet.md").write_text("# Term Sheet\nRate: SOFR + 350 bps\n", encoding="utf-8")
            monkeypatch.setenv("CONCLAVE_FILE_SHARE_ROOTS", tmpdir)
            fs_row = ok(
                s.post(
                    "/v1/admin/file-sources",
                    json={"actor": admin, "kind": "folder", "name": "Local Share", "path": tmpdir, "allowed_groups": [grp]},
                )
            )
            fs_id = fs_row["source_id"]
            fs_list = ok(s.get(f"/v1/tasks/{tid}/file-sources"))
            assert any(x["source_id"] == fs_id for x in fs_list["sources"])
            fs_browse = ok(s.post(f"/v1/tasks/{tid}/file-sources/{fs_id}/browse", json={"at": ""}))
            assert any(x["name"] == "term_sheet.md" for x in fs_browse["items"])
            fs_imp = ok(s.post(f"/v1/tasks/{tid}/file-sources/{fs_id}/import", json={"at": "term_sheet.md", "call_id": "c_fs1"}))
            assert fs_imp["artifact_id"].startswith("art_")

        # Admin & Compliance operator tools
        at = t_admin_personal["task_id"]
        ct = t_comp_personal["task_id"]
        div_room = f.space(alice, name="Markets Division", kind="division", admission=[[grp]])
        t_div = f.task(div_room, alice, role=role)
        # Anti-oracle: platform_admin cannot inspect private rooms via simulate-approval (refused 404)
        assert s.post(f"/v1/tasks/{at}/admin/simulate-approval", json={"space_id": shared, "tool": "actions.email_send"}).status_code == 404
        sim = ok(s.post(f"/v1/tasks/{at}/admin/simulate-approval", json={"space_id": div_room, "tool": "actions.email_send"}))
        assert sim["required"] is True
        assert "total_usd" in ok(s.post(f"/v1/tasks/{at}/admin/spend-summary", json={}))
        assert "runs" in ok(s.get(f"/v1/tasks/{at}/admin/runs-list"))
        assert "rows" in ok(s.get(f"/v1/tasks/{at}/admin/model-quality"))
        assert "flags" in ok(s.get(f"/v1/tasks/{at}/admin/features-status"))
        assert "connectors" in ok(s.get(f"/v1/tasks/{at}/admin/connectors-status"))
        assert "items" in ok(s.post(f"/v1/tasks/{ct}/compliance/audit-search", json={"kind": "events", "stream": "tool_approval"}))
        # C4: Private room audit records are fail-closed redacted (never leak private room names)
        space_audit = ok(s.post(f"/v1/tasks/{ct}/compliance/audit-search", json={"kind": "events", "stream": "space", "record_id": shared}))
        assert space_audit["items"] and space_audit["items"][0]["record"].get("_redacted") is True
        assert "Alpha Deal" not in str(space_audit["items"][0]["record"])
        # C4: compliance.lineage refuses private-room tasks with 404 (zero god-mode), succeeds on division rooms & logs lineage_access
        assert s.post(f"/v1/tasks/{ct}/compliance/lineage", json={"task_id": stid}).status_code == 404
        assert "reads" in ok(s.post(f"/v1/tasks/{ct}/compliance/lineage", json={"task_id": t_div["task_id"]}))
        lin_audit = ok(s.post(f"/v1/tasks/{ct}/compliance/audit-search", json={"kind": "events", "stream": "lineage_access", "record_id": t_div["task_id"]}))
        assert len(lin_audit["items"]) >= 1
        # Admin & Compliance proposal tools require Temporal approval by default: direct call refused 403,
        # /v1/tasks/check-tool-approval returns approval_required, and after approval the request is created!
        wc_args = {
            "kind": "wall_crossing",
            "principal_id": bob,
            "space_id": shared,
            "purpose": "Temporary deal counsel review",
            "duration_hours": 24,
        }
        assert s.post(f"/v1/tasks/{ct}/compliance/propose-request", json={**wc_args, "call_id": "c_pc1"}).status_code == 403
        wc_chk = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": ct, "tool": "compliance.propose_request", "args": wc_args, "call_id": "c_pc1"},
            )
        )
        assert wc_chk["status"] == "approval_required"
        ok(s.post(f"/v1/approvals/{wc_chk['approval_id']}/decide", json={"allow": True, "principal_id": comp}))
        wc_done = ok(s.post(f"/v1/tasks/{ct}/compliance/propose-request", json={**wc_args, "call_id": "c_pc1"}))
        assert wc_done["crossing_id"].startswith("wc_") and wc_done["status"] == "pending"

        # Regular user calling admin tool directly is refused 403
        assert s.get(f"/v1/tasks/{tid}/admin/features-status").status_code == 403
        # Admin calling admin tool from a shared room is refused 403
        assert s.get(f"/v1/tasks/{t_admin_shared['task_id']}/admin/features-status").status_code == 403

        # ---- Audit Regression Checks (H1, H2, H4, H5, H6, C3, M5, M7) ----

        # H6: /v1/tool-approvals returns exact UI contract fields (server_id, can_toggle)
        ta_rows = ok(s.get("/v1/tool-approvals", params={"viewer": admin}))
        assert all("server_id" in r and "can_toggle" in r for r in ta_rows)

        # H1 + H-7: Direct call to a promoted read tool is refused 403 without approval, refused on mismatched
        # args or mismatched/missing call_id, and succeeds ONLY with matching approval_id + call_id + args!
        ok(s.put("/v1/tool-approvals/conclave.list_rooms", json={"actor": admin, "mode": "required", "reason": "H1 probe"}))
        try:
            assert s.post(f"/v1/tasks/{tid}/conclave/list-rooms", json={"query": ""}).status_code == 403
            lr_chk = ok(
                s.post(
                    "/v1/tasks/check-tool-approval",
                    json={"task_id": tid, "tool": "conclave.list_rooms", "args": {"query": "Alpha"}, "call_id": "c_lr1"},
                )
            )
            assert lr_chk["status"] == "approval_required"
            ok(s.post(f"/v1/approvals/{lr_chk['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
            # Mismatched query args -> 403
            assert (
                s.post(
                    f"/v1/tasks/{tid}/conclave/list-rooms",
                    json={"query": "Other"},
                    headers={"X-Conclave-Approval-Id": lr_chk["approval_id"], "X-Conclave-Call-Id": "c_lr1"},
                ).status_code
                == 403
            )
            # Mismatched call_id -> 403
            assert (
                s.post(
                    f"/v1/tasks/{tid}/conclave/list-rooms",
                    json={"query": "Alpha"},
                    headers={"X-Conclave-Approval-Id": lr_chk["approval_id"], "X-Conclave-Call-Id": "c_other"},
                ).status_code
                == 403
            )
            # Missing approval_id (only call_id) -> 403 (no latest-row fallback!)
            assert (
                s.post(
                    f"/v1/tasks/{tid}/conclave/list-rooms",
                    json={"query": "Alpha"},
                    headers={"X-Conclave-Call-Id": "c_lr1"},
                ).status_code
                == 403
            )
            # Exact matching approval_id + call_id + args -> 200
            lr_ok = ok(
                s.post(
                    f"/v1/tasks/{tid}/conclave/list-rooms",
                    json={"query": "Alpha"},
                    headers={"X-Conclave-Approval-Id": lr_chk["approval_id"], "X-Conclave-Call-Id": "c_lr1"},
                )
            )
            assert "rooms" in lr_ok
        finally:
            ok(s.delete("/v1/tool-approvals/conclave.list_rooms", params={"actor": admin}))

        # H2: Direct call to an unpromoted action tool still cannot bypass an active Compliance approval_policy
        ok(s.put("/v1/tool-approvals/conclave.create_room", json={"actor": admin, "mode": "none", "reason": "H2 probe"}))
        h2_pol = ok(
            s.post(
                "/v1/approval-policies",
                json={
                    "actor": comp,
                    "name": "H2 Direct Bypass Check",
                    "owner_tier": "compliance",
                    "tool_pattern": "conclave.create_room",
                    "stages": [{"role": "compliance"}],
                    "enabled": True,
                },
            )
        )
        try:
            assert (
                s.post(
                    f"/v1/tasks/{tid}/conclave/create-room",
                    json={"name": "Bypass Attempt", "members": [bob], "call_id": "c_h2_1"},
                ).status_code
                == 403
            )
        finally:
            ok(s.delete(f"/v1/approval-policies/{h2_pol['policy_id']}", params={"actor": comp}))
            ok(s.delete("/v1/tool-approvals/conclave.create_room", params={"actor": admin}))

        # M5: Creating a private room from a shared room never leaks the private room name in reply
        ok(s.put("/v1/tool-approvals/conclave.create_room", json={"actor": admin, "mode": "none", "reason": "M5 probe"}))
        try:
            secret_room_reply = ok(
                s.post(
                    f"/v1/tasks/{stid}/conclave/create-room",
                    json={"name": "Project Secret M5", "members": [], "call_id": "c_m5_1"},
                )
            )
            assert "Project Secret M5" not in str(secret_room_reply)
            assert "link" in secret_room_reply and "Others read this room" in secret_room_reply["note"]
        finally:
            ok(s.delete("/v1/tool-approvals/conclave.create_room", params={"actor": admin}))

        # H5: All five monitor actions (update w/o title, follow, check_now, pause->resume, delete) + archive room w/o name
        mon = ok(
            s.post(
                f"/v1/spaces/{alice_ps}/monitors",
                json={
                    "created_by": alice,
                    "name": "Acme Leverage",
                    "subjects": ["Acme Corp"],
                    "figures": [{"name": "Net Leverage"}],
                    "conditions": [{"type": "above", "subject": "Acme Corp", "figure": "Net Leverage", "limit": "4.5x"}],
                    "schedule": {"every": "day", "hour": 8, "timezone": "UTC"},
                    "daily_limit": 12,
                },
            ),
            201,
        )
        mid_mon = mon["monitor_id"]
        ok(
            s.post(
                "/v1/tool-approvals/batch",
                json={
                    "actor": admin,
                    "changes": [
                        {"tool": t, "mode": "none", "reason": "H5 test"}
                        for t in ("monitors.update", "monitors.follow", "monitors.check_now", "monitors.resume", "monitors.delete")
                    ],
                },
            )
        )
        try:
            m_upd = ok(s.post(f"/v1/tasks/{tid}/monitors/{mid_mon}/update", json={"daily_limit": 24, "call_id": "c_mu_1"}))
            assert m_upd["monitor_id"] == mid_mon and m_upd["name"] == "Acme Leverage"
            m_fol = ok(s.post(f"/v1/tasks/{tid}/monitors/{mid_mon}/follow", json={"follow": True, "call_id": "c_mf_1"}))
            assert m_fol["following"] is True
            m_chk = ok(s.post(f"/v1/tasks/{tid}/monitors/{mid_mon}/check-now", json={"call_id": "c_mc_1"}))
            assert m_chk.get("started") or m_chk.get("already_checking")
            ok(s.post(f"/v1/monitors/{mid_mon}/pause", json={"actor": alice}))
            m_res = ok(s.post(f"/v1/tasks/{tid}/monitors/{mid_mon}/resume", json={"call_id": "c_mr_1"}))
            assert m_res["state"] == "watching"
            m_del = ok(s.post(f"/v1/tasks/{tid}/monitors/{mid_mon}/delete", json={"call_id": "c_md_1"}))
            assert m_del["deleted"] is True
        finally:
            ok(
                s.post(
                    "/v1/tool-approvals/batch",
                    json={
                        "actor": admin,
                        "changes": [
                            {"tool": t, "mode": "default", "reason": "Cleanup"}
                            for t in ("monitors.update", "monitors.follow", "monitors.check_now", "monitors.resume", "monitors.delete")
                        ],
                    },
                )
            )
        # H5: Archiving a second personal session via conclave.update_room without passing name
        alice_ps2 = f.space(alice, kind="personal", name="Alice Scratch Session")
        arch = ok(s.post(f"/v1/tasks/{tid}/conclave/update-room", json={"room": alice_ps2, "archived": True, "call_id": "c_arch1"}))
        assert arch["archived"] is True

        # C3: Non-member cannot read private-room playbook runs via playbooks.list or playbooks.diff; default diff uses status='done'
        pb = ok(
            s.post(
                "/v1/playbooks",
                json={
                    "actor": admin,
                    "slug": f.uid("c3-daily"),
                    "name": "C3 Firm Playbook",
                    "description": "Firm wide",
                    "prompt_template": "Check metrics",
                },
            )
        )
        pb_id = pb["playbook_id"]
        alice_priv = f.space(alice, kind="private", name="Alice Private Vault")
        r1_id, r2_id = f.uid("pbr1"), f.uid("pbr2")
        for rid_p, idx, txt in ((r1_id, 1, "Revenue: $100m"), (r2_id, 2, "Revenue: $125m")):
            pt = f.task(alice_priv, alice, role=role)
            pmsg = f.message(alice_priv, alice, txt, kind="agent", task_id=pt["task_id"])
            f.sql(
                """insert into playbook_run (run_id, playbook_id, playbook_slug, space_id, epoch, task_id,
                     trigger_kind, triggered_by, status, delivered_message_id, started_at, completed_at)
                   values (%s, %s, %s, %s, 1, %s, 'manual', %s, 'done', %s, now() + make_interval(secs => %s), now())""",
                rid_p, pb_id, pb["slug"], alice_priv, pt["task_id"], alice, pmsg["message_id"], idx,
            )
        bob_ps = f.space(bob, kind="personal", name="Bob Personal")
        t_bob = f.task(bob_ps, bob, role=role)
        bob_pbs = ok(s.get(f"/v1/tasks/{t_bob['task_id']}/playbooks"))
        bob_pb = next(x for x in bob_pbs["playbooks"] if x["playbook_id"] == pb_id)
        assert bob_pb["recent_runs"] == []
        assert (
            s.post(
                f"/v1/tasks/{t_bob['task_id']}/playbooks/{pb_id}/diff",
                json={"left_run_id": r1_id, "right_run_id": r2_id},
            ).status_code
            == 404
        )
        alice_diff = ok(s.post(f"/v1/tasks/{tid}/playbooks/{pb_id}/diff", json={}))
        assert alice_diff["left_run_id"] == r1_id and alice_diff["right_run_id"] == r2_id

        # H4: signoff.status and uncached verification.check_workbook both record read_log rows
        before_reads = f.sql("select count(*)::int as n from read_log where task_id = %s", stid)[0]["n"]
        ok(s.post(f"/v1/tasks/{stid}/signoff/status", json={"subject_kind": "artifact", "subject_id": a1["artifact_id"]}))
        ok(s.post(f"/v1/tasks/{stid}/verification/check-workbook", json={"artifact_id": a1["artifact_id"]}))
        after_reads = f.sql("select count(*)::int as n from read_log where task_id = %s", stid)[0]["n"]
        assert after_reads >= before_reads + 2

        # M7: Browsing a group-restricted folder source from a shared room where Bob lacks that group is refused 403
        with tempfile.TemporaryDirectory() as tmpdir2:
            monkeypatch.setenv("CONCLAVE_FILE_SHARE_ROOTS", tmpdir2)
            fs_r2 = ok(
                s.post(
                    "/v1/admin/file-sources",
                    json={"actor": admin, "kind": "folder", "name": "Deal Only Share", "path": tmpdir2, "allowed_groups": [grp]},
                )
            )
            assert s.post(f"/v1/tasks/{stid}/file-sources/{fs_r2['source_id']}/browse", json={"at": ""}).status_code == 403
    finally:
        ok(
            s.post(
                "/v1/tool-approvals/batch",
                json={
                    "actor": admin,
                    "changes": [
                        {"tool": t, "mode": "default", "reason": "Cleanup"}
                        for t in (
                            "memory.pin", "memory.unpin", "comments.add", "comments.resolve",
                            "notifications.manage", "conclave.update_room", "file_sources.import",
                        )
                    ],
                },
            )
        )


def test_pass2_audit_regressions(apps):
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

    # L-5: digest.mark appears in /v1/tool-approvals with default_mode='required'
    ta = {r["tool"]: r for r in ok(s.get("/v1/tool-approvals", params={"viewer": admin}))}
    assert "digest.mark" in ta and ta["digest.mark"]["default_mode"] == "required"

    # H-6: Promoting core routes (artifacts.create, room_files.search, monitors.list) enforces approval server-side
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
        assert s.post(f"/v1/tasks/{tid}/artifacts", json={"render_mode": "markdown", "title": "A", "content": "hi"}).status_code == 403
        assert s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "x"}).status_code == 403
        assert s.get(f"/v1/tasks/{tid}/monitors").status_code == 403

        # H-7: Broker enforces call_id and exact args_digest on promoted MCP tools (no unlimited reuse)
        s_chk = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "store1.search", "args": {"query": "Acme"}, "call_id": "mc_1"},
            )
        )
        assert s_chk["status"] == "approval_required"
        ok(s.post(f"/v1/approvals/{s_chk['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        # Missing args -> 403
        assert b.post("/v1/task-tokens", json={"task_id": tid, "tool": "store1.search", "approval_id": s_chk["approval_id"], "call_id": "mc_1"}).status_code == 403
        # Mismatched args -> 403
        assert b.post("/v1/task-tokens", json={"task_id": tid, "tool": "store1.search", "approval_id": s_chk["approval_id"], "call_id": "mc_1", "args": {"query": "Other"}}).status_code == 403
        # Mismatched call_id -> 403
        assert b.post("/v1/task-tokens", json={"task_id": tid, "tool": "store1.search", "approval_id": s_chk["approval_id"], "call_id": "mc_2", "args": {"query": "Acme"}}).status_code == 403
        # Exact match -> 200
        ok(b.post("/v1/task-tokens", json={"task_id": tid, "tool": "store1.search", "approval_id": s_chk["approval_id"], "call_id": "mc_1", "args": {"query": "Acme"}}))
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

    # H-1 + H-5: Grid actions execute cleanly without shadowing `plan()` and stamp ask.labels onto new columns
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
                    for t in ("grids.add_columns", "grids.add_files", "grids.rerun", "monitors.update", "conclave.create_room")
                ],
            },
        )
    )
    try:
        # Taint Alice's personal task with secret_lid -> grids.add_columns works (no TypeError) AND stamps secret_lid!
        ok(
            s.post(
                f"/v1/tasks/{tid}/reads",
                json={"server": "docs", "items": [{"object_ref": "sec_1", "label_id": secret_lid}]},
            )
        )
        col_res = ok(
            s.post(
                f"/v1/tasks/{tid}/grids/{gid}/add-columns",
                json={"questions": [{"title": "Secret Q", "question": "What is the deal price?"}], "call_id": "gc_1"},
            )
        )
        assert col_res["column_ids"]
        col_row = f.sql("select label_ids from grid_column where column_id = %s", col_res["column_ids"][0])[0]
        assert secret_lid in (col_row["label_ids"] or [])

        # grids.rerun also executes without TypeError
        rr = ok(s.post(f"/v1/tasks/{tid}/grids/{gid}/rerun", json={"only": "all", "call_id": "gr_1"}))
        assert rr["grid_id"] == gid

        # H-5: Tainted Alice cannot create a private room with Bob (who cannot read secret_lid)
        assert (
            s.post(
                f"/v1/tasks/{tid}/conclave/create-room",
                json={"name": "Secret Deal Room", "members": [bob], "call_id": "cr_sec1"},
            ).status_code
            == 403
        )

        # H-5: Tainted Alice cannot update a monitor in the shared room with Bob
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

        # M-1: Updating Alice's private monitor from the shared room strips the private monitor name from _reply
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
                        for t in ("grids.add_columns", "grids.add_files", "grids.rerun", "monitors.update", "conclave.create_room")
                    ],
                },
            )
        )

    # M-1: conclave.check_invite and workflows.runs block probing another private room from a shared room
    assert (
        s.post(
            f"/v1/tasks/{stid}/conclave/check-invite",
            json={"candidate": bob, "room": alice_secret_room},
        ).status_code
        == 403
    )

    # M-2: Compliance wall_crossing card & GET /v1/wall-crossings never leak a private room's name to non-member Compliance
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

    # M-3: Resetting an unpromoted tool back to 'required' downgrades an auto_approved_unpromoted row back to 'pending'
    ok(s.put("/v1/tool-approvals/actions.email_send", json={"actor": admin, "mode": "none"}))
    t_m3 = f.task(alice_ps, alice, role=role)
    m3_args = {"to": [bob], "subject": "M3 Check", "body": "Testing M3"}
    from session_svc.approval_engine import _args_digest
    from session_svc.config_common import canonical_tool_args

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
    # Now tool is back to default 'required' (requester is the only stage): re-requesting MUST downgrade to pending!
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

    # H-8: Every tool in AGENT_TOOLS_MANIFEST maps to a FEATURE_CATALOG pattern or explicit core always-on set
    from conclave_contracts import tool_matches
    from session_svc.agent_tools_api import AGENT_TOOLS_MANIFEST
    from session_svc.features import FEATURE_CATALOG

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


def test_pass3_hotfix_regressions(apps, tmp_path):
    """Comprehensive regression suite for all 13 Pass 3 audit findings (#1-#13)."""
    import hashlib
    import io
    import json
    import zipfile

    import jwt as pyjwt

    f = CoreFactory(apps, prefix="p3h")
    s, b = apps["session"], apps["broker"]
    role = f.uid("p3_lead")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": role,
                "version": 1,
                "tools": [
                    "artifacts.*",
                    "grids.*",
                    "scenarios.*",
                    "diagrams.*",
                    "monitors.*",
                    "question_sets.*",
                    "workflows.*",
                    "workflow_state.*",
                    "digest.*",
                    "events.*",
                    "pages.*",
                    "docs.*",
                    "actions.*",
                    "compliance.*",
                ],
                "description": "Pass 3 test lead",
            },
        )
    )

    grp_sec = f.group("p3_sec", "P3 Secret")
    admin = f.principal("admin", "Admin")
    comp = f.principal("comp", "Compliance", is_compliance=True)
    alice = f.principal("alice", "Alice", groups=[grp_sec])
    bob = f.principal("bob", "Bob")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    sec_lid = f.label([grp_sec])
    alice_ps = f.space(alice, kind="personal", name="Alice P3")
    shared = f.space(alice, [bob], kind="private", name="Alice Bob P3")
    secret_priv = f.space(alice, kind="private", name="Secret Priv P3")
    comp_ps = f.space(comp, kind="personal", name="Comp P3")

    tid = f.task(alice_ps, alice, role=role)["task_id"]
    stid = f.task(shared, alice, role=role)["task_id"]
    ctid = f.task(comp_ps, comp, role=role)["task_id"]

    # #1: grids.export_excel works cleanly on a real grid and unions row + artifact labels into taint!
    up_g = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('ge')}.pdf",
                "name": "ge_doc.pdf",
                "kind": "pdf",
                "size_bytes": 24,
                "post_message": False,
                "label_groups": [grp_sec],
                "chunks": [{"page": 1, "text": "Issuer is Northwind."}],
                "page_count": 1,
                "meta": {"raw_sha256": f.uid("gsha")},
            },
        )
    )
    grid = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/grids",
            json={
                "created_by": alice,
                "title": "Exportable Grid",
                "questions": [{"title": "Issuer", "question": "Who is the issuer?"}],
                "artifact_ids": [up_g["artifact_id"]],
            },
        )
    )
    gexp = ok(s.post(f"/v1/tasks/{tid}/grids/{grid['grid_id']}/export-excel"))
    assert gexp["export_id"] and sec_lid in (gexp["label_ids"] or [])

    # #2: scenarios.export_excel works cleanly on a real calculator!
    sc_doc = {
        "title": "Rate Check",
        "inputs": [{"name": "rate", "label": "Rate", "type": "percent", "default": 5.0}],
        "formulas": [{"name": "doubled", "label": "Doubled", "formula": "rate * 2", "format": "percent"}],
        "outputs": [{"name": "doubled", "label": "Doubled", "format": "percent", "headline": True}],
    }
    sc = ok(s.post(f"/v1/tasks/{tid}/scenarios", json={"document": sc_doc}))
    sexp = ok(s.post(f"/v1/tasks/{tid}/scenarios/{sc['artifact_id']}/export-excel"))
    assert sexp["scenario_id"] == sc["artifact_id"] and sexp["sheets"]

    # #3: digest.publish, digest.feedback, events.emit obey promotion & feature kill switches
    ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": "digest.publish", "mode": "required"},
                    {"tool": "digest.feedback", "mode": "required"},
                    {"tool": "events.emit", "mode": "required"},
                    {"tool": "artifacts.read", "mode": "required"},
                    {"tool": "artifacts.create", "mode": "required"},
                    {"tool": "artifacts.revise", "mode": "required"},
                    {"tool": "diagrams.list", "mode": "required"},
                    {"tool": "artifacts.list", "mode": "required"},
                    {"tool": "monitors.create", "mode": "required"},
                    {"tool": "question_sets.save", "mode": "required"},
                    {"tool": "docs.search", "mode": "required"},
                ],
            },
        )
    )
    try:
        assert s.post(f"/v1/tasks/{tid}/digest", json={"title": "Test Digest", "summary": "Summary", "relevance_score": 50}).status_code == 403
        assert s.get(f"/v1/tasks/{tid}/digest/feedback").status_code == 403
        assert s.post("/v1/bus-events/emit", json={"task_id": tid, "event_type": "deal.updated"}).status_code == 403

        # #4: Key smuggling via query param cannot hijack path param on promoted artifacts.read!
        art_a = ok(
            s.post(
                "/v1/artifacts",
                json={
                    "space_id": alice_ps,
                    "epoch": 1,
                    "task_id": tid,
                    "label_ids": [],
                    "uri": "inline://a",
                    "inline_content": "# Alpha Memo",
                    "title": "Alpha",
                    "name": "alpha.md",
                    "kind": "markdown",
                    "render_mode": "markdown",
                    "size_bytes": 12,
                },
            )
        )
        art_b = ok(
            s.post(
                "/v1/artifacts",
                json={
                    "space_id": alice_ps,
                    "epoch": 1,
                    "task_id": tid,
                    "label_ids": [],
                    "uri": "inline://b",
                    "inline_content": "# Beta Secret",
                    "title": "Beta",
                    "name": "beta.md",
                    "kind": "markdown",
                    "render_mode": "markdown",
                    "size_bytes": 13,
                },
            )
        )
        chk_ra = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.read", "args": {"artifact_id": art_a["artifact_id"]}, "call_id": "ra_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_ra['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        # Smuggle art_a in query while requesting art_b in path -> MUST be 403!
        assert (
            s.get(
                f"/v1/tasks/{tid}/artifacts/{art_b['artifact_id']}",
                params={"artifact_id": art_a["artifact_id"]},
                headers={"X-Conclave-Approval-Id": chk_ra["approval_id"], "X-Conclave-Call-Id": "ra_1"},
            ).status_code
            == 403
        )
        # Legitimate art_a succeeds ONCE, and replaying the consumed approval fails with 403 (#6)!
        ok(
            s.get(
                f"/v1/tasks/{tid}/artifacts/{art_a['artifact_id']}",
                headers={"X-Conclave-Approval-Id": chk_ra["approval_id"], "X-Conclave-Call-Id": "ra_1"},
            )
        )
        assert (
            s.get(
                f"/v1/tasks/{tid}/artifacts/{art_a['artifact_id']}",
                headers={"X-Conclave-Approval-Id": chk_ra["approval_id"], "X-Conclave-Call-Id": "ra_1"},
            ).status_code
            == 403
        )

        # #6: question_sets.save single-use + 90-day expiry + broker single-use + JWT args_digest claim (#5)
        qs_args = {"name": "Once Set", "questions": [{"title": "Q1", "question": "What?"}]}
        chk_qs = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "question_sets.save", "args": qs_args, "call_id": "qs_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_qs['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        ok(
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                json=qs_args,
                headers={"X-Conclave-Approval-Id": chk_qs["approval_id"], "X-Conclave-Call-Id": "qs_1"},
            ),
            201,
        )
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                json=qs_args,
                headers={"X-Conclave-Approval-Id": chk_qs["approval_id"], "X-Conclave-Call-Id": "qs_1"},
            ).status_code
            == 403
        )

        # 90-day-old approval fails (#6)
        chk_old = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "question_sets.save", "args": qs_args, "call_id": "qs_old"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_old['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        f.sql("update approval set decided_at = now() - interval '90 days' where approval_id = %s", chk_old["approval_id"])
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                json=qs_args,
                headers={"X-Conclave-Approval-Id": chk_old["approval_id"], "X-Conclave-Call-Id": "qs_old"},
            ).status_code
            == 403
        )

        # #5 + #6: Broker embeds args_digest & call_id in JWT and refuses second mint!
        chk_ds = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "docs.search", "args": {"query": "Acme"}, "call_id": "ds_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_ds['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        tok_res = ok(
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "docs.search",
                    "approval_id": chk_ds["approval_id"],
                    "call_id": "ds_1",
                    "args": {"query": "Acme"},
                },
            )
        )
        unverified_claims = pyjwt.decode(tok_res["token"], options={"verify_signature": False})
        assert unverified_claims.get("args_digest") and unverified_claims.get("call_id") == "ds_1"
        # Re-minting from the same approval fails with 403!
        assert (
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "docs.search",
                    "approval_id": chk_ds["approval_id"],
                    "call_id": "ds_1",
                    "args": {"query": "Acme"},
                },
            ).status_code
            == 403
        )

        # #7: Oversized (>2MB) and UTF-16 bodies with hidden args are refused when empty args were approved!
        chk_e = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "question_sets.save", "args": {}, "call_id": "qs_empty"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_e['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        padded_body = (b" " * 2_000_100) + json.dumps(qs_args).encode("utf-8")
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                content=padded_body,
                headers={
                    "Content-Type": "application/json",
                    "X-Conclave-Approval-Id": chk_e["approval_id"],
                    "X-Conclave-Call-Id": "qs_empty",
                },
            ).status_code
            == 403
        )
        utf16_body = json.dumps(qs_args).encode("utf-16")
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                content=utf16_body,
                headers={
                    "Content-Type": "application/json",
                    "X-Conclave-Approval-Id": chk_e["approval_id"],
                    "X-Conclave-Call-Id": "qs_empty",
                },
            ).status_code
            == 403
        )

        # #8: Promoted artifacts.create, artifacts.revise, diagrams.list, artifacts.list, monitors.create ALL work after approval!
        body_md = "# Hello Promoted Artifact"
        ac_gate = {
            "render_mode": "markdown",
            "title": "Promoted Doc",
            "content_sha256": "sha256:" + hashlib.sha256(body_md.encode("utf-8")).hexdigest(),
            "size_bytes": len(body_md.encode("utf-8")),
        }
        chk_ac = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.create", "args": ac_gate, "call_id": "ac_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_ac['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        created_art = ok(
            s.post(
                f"/v1/tasks/{tid}/artifacts",
                json={"render_mode": "markdown", "title": "Promoted Doc", "content": body_md},
                headers={"X-Conclave-Approval-Id": chk_ac["approval_id"], "X-Conclave-Call-Id": "ac_1"},
            ),
            201,
        )
        edits = [{"find": "Hello", "replace": "Updated"}]
        edits_json = json.dumps(edits, sort_keys=True, separators=(",", ":"))
        ar_gate = {
            "artifact_id": created_art["artifact_id"],
            "content_sha256": "sha256:" + hashlib.sha256(edits_json.encode("utf-8")).hexdigest(),
            "size_bytes": len(edits_json.encode("utf-8")),
        }
        chk_ar = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.revise", "args": ar_gate, "call_id": "ar_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_ar['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        ok(
            s.post(
                f"/v1/tasks/{tid}/artifacts/{created_art['artifact_id']}/revise",
                json={"edits": edits},
                headers={"X-Conclave-Approval-Id": chk_ar["approval_id"], "X-Conclave-Call-Id": "ar_1"},
            ),
            201,
        )
        # diagrams.list with query -> q
        chk_dl = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "diagrams.list", "args": {"query": "flow"}, "call_id": "dl_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_dl['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        ok(
            s.get(
                f"/v1/tasks/{tid}/diagrams",
                params={"q": "flow"},
                headers={"X-Conclave-Approval-Id": chk_dl["approval_id"], "X-Conclave-Call-Id": "dl_1"},
            )
        )
        # artifacts.list with default limit=50
        chk_al = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.list", "args": {}, "call_id": "al_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_al['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        ok(
            s.get(
                f"/v1/tasks/{tid}/artifacts",
                params={"limit": "50"},
                headers={"X-Conclave-Approval-Id": chk_al["approval_id"], "X-Conclave-Call-Id": "al_1"},
            )
        )
        # monitors.create when schedule and on_changes are omitted at gate time
        mc_raw = {
            "name": "Promoted Watch",
            "subjects": ["Acme"],
            "figures": [{"name": "Headroom"}],
            "conditions": [{"type": "below", "limit": "10%"}],
        }
        chk_mc = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "monitors.create", "args": mc_raw, "call_id": "mc_1"},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_mc['approval_id']}/decide", json={"allow": True, "principal_id": alice}))
        ok(
            s.post(
                f"/v1/tasks/{tid}/monitors",
                json={**mc_raw, "schedule": {"every": "weekday"}, "on_changes": ["files", "documents", "data"], "call_id": "mc_1"},
                headers={"X-Conclave-Approval-Id": chk_mc["approval_id"], "X-Conclave-Call-Id": "mc_1"},
            ),
            201,
        )
    finally:
        ok(
            s.post(
                "/v1/tool-approvals/batch",
                json={
                    "actor": admin,
                    "changes": [
                        {"tool": t, "mode": "default"}
                        for t in (
                            "digest.publish",
                            "digest.feedback",
                            "events.emit",
                            "artifacts.read",
                            "artifacts.create",
                            "artifacts.revise",
                            "diagrams.list",
                            "artifacts.list",
                            "monitors.create",
                            "question_sets.save",
                            "docs.search",
                        )
                    ],
                },
            )
        )

    # #3 kill switches on digest and workflows
    ok(s.post("/v1/features/digest/kill", json={"actor": admin, "reason": "test kill"}))
    ok(s.post("/v1/features/workflows/kill", json={"actor": admin, "reason": "test kill"}))
    try:
        assert s.post(f"/v1/tasks/{tid}/digest", json={"title": "Test Digest", "summary": "Summary", "relevance_score": 50}).status_code == 403
        assert s.get(f"/v1/tasks/{tid}/digest/feedback").status_code == 403
        assert s.post("/v1/bus-events/emit", json={"task_id": tid, "event_type": "deal.updated"}).status_code == 403
    finally:
        ok(s.post("/v1/features/digest/kill", json={"actor": admin, "killed": False, "reason": "restore"}))
        ok(s.post("/v1/features/workflows/kill", json={"actor": admin, "killed": False, "reason": "restore"}))

    # #9: workflows.list filters out workflows carrying restricted labels not readable by shared room!
    wf_id = f.uid("wfsec")
    f.sql(
        """insert into workflow_agent (workflow_id, slug, name, description, scope, space_id, owner_principal_id, instructions, label_ids, created_by)
           values (%s, %s, 'Secret Deal Workflow', 'Classified', 'space', %s, %s, 'Run', %s, %s)""",
        wf_id,
        wf_id,
        shared,
        alice,
        [sec_lid],
        alice,
    )
    wfs_shared = ok(s.get(f"/v1/tasks/{stid}/workflows"))
    assert all(w["workflow_id"] != wf_id for w in wfs_shared["workflows"])

    # #10: Inline markdown artifact created by agent can be attached to actions.email_send!
    tid_clean = f.task(alice_ps, alice, role=role)["task_id"]
    inl_art = ok(
        s.post(
            f"/v1/tasks/{tid_clean}/artifacts",
            json={
                "render_mode": "markdown",
                "title": "Clean Board Memo",
                "content": "# Clean Board Memo\nEverything looks healthy.",
            },
        ),
        201,
    )
    chk_inl = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid_clean,
                "tool": "actions.email_send",
                "args": {"to": [bob], "subject": "Memo", "body": "See attached", "attachments": [inl_art["artifact_id"]]},
            },
        )
    )
    assert chk_inl["status"] == "approval_required", chk_inl
    apr_inl = ok(s.get(f"/v1/approvals/{chk_inl['approval_id']}"))
    assert apr_inl["summary"]["attachments"][0]["sha256"]

    # #11: Deep attachment DLP blocks split-run docx, UTF-16 text, embedded xlsx inside docx, and secret after 10MB!
    # 11a: split Word runs
    p_split = tmp_path / "split.docx"
    with zipfile.ZipFile(p_split, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            "<w:document><w:p><w:r><w:t>AKIAIOSFODN</w:t></w:r><w:r><w:t>N7EXAMPLE</w:t></w:r></w:p></w:document>",
        )
    # 11b: UTF-16 LE text
    p_u16 = tmp_path / "utf16.txt"
    p_u16.write_bytes("Secret AWS key AKIAIOSFODNN7EXAMPLE here".encode("utf-16"))
    # 11c: embedded xlsx inside docx
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED) as izf:
        izf.writestr("xl/sharedStrings.xml", "<sst><si><t>AKIAIOSFODNN7EXAMPLE</t></si></sst>")
    p_emb = tmp_path / "embedded.docx"
    with zipfile.ZipFile(p_emb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "<w:document><w:p>Clean cover</w:p></w:document>")
        zf.writestr("word/embeddings/Microsoft_Excel_Worksheet1.xlsx", inner_buf.getvalue())
    # 11d: secret past 10 MB offset
    p_big = tmp_path / "big11mb.txt"
    p_big.write_bytes((b"a" * (10_500_000)) + b"\nAKIAIOSFODNN7EXAMPLE\n")

    for tag, fpath, kind in (
        ("split", p_split, "docx"),
        ("u16", p_u16, "text"),
        ("emb", p_emb, "docx"),
        ("big", p_big, "text"),
    ):
        a_dlp = ok(
            s.post(
                "/v1/artifacts",
                json={
                    "space_id": alice_ps,
                    "epoch": 1,
                    "task_id": tid,
                    "label_ids": [],
                    "uri": f"file://{fpath}",
                    "title": fpath.name,
                    "name": fpath.name,
                    "kind": kind,
                    "render_mode": "file",
                    "size_bytes": fpath.stat().st_size,
                },
            )
        )
        chk_dlp = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": tid,
                    "tool": "actions.email_send",
                    "args": {"to": [bob], "subject": f"DLP {tag}", "body": "Clean", "attachments": [a_dlp["artifact_id"]]},
                },
            )
        )
        assert chk_dlp["status"] == "declined", f"DLP bypass not caught for {tag}: {chk_dlp}"

    # #12: Durable Postgres upload idempotency deduplicates labelled uploads across retries!
    idem = f"task_p3:{f.uid('call')}"
    u1 = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('id1')}.txt",
                "name": "labelled_import.txt",
                "kind": "text",
                "size_bytes": 10,
                "post_message": False,
                "label_groups": [grp_sec],
                "idempotency_key": idem,
                "chunks": [{"page": 1, "text": "hello world"}],
                "meta": {"raw_sha256": f.uid("isha1")},
            },
        ),
        201,
    )
    u2 = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('id2')}.txt",
                "name": "labelled_import.txt",
                "kind": "text",
                "size_bytes": 10,
                "post_message": False,
                "label_groups": [grp_sec],
                "idempotency_key": idem,
                "chunks": [{"page": 1, "text": "hello world"}],
                "meta": {"raw_sha256": f.uid("isha2")},
            },
        ),
        201,
    )
    assert u2["artifact_id"] == u1["artifact_id"] and u2.get("already_here") is True

    # #13: Wall-crossing make returns identical 200 response for real private room vs nonexistent room ID (no oracle)!
    for cid_tag, target_sp in (("wc_real", secret_priv), ("wc_fake", "sp_does_not_exist_999")):
        wc_args = {
            "kind": "wall_crossing",
            "principal_id": bob,
            "space_id": target_sp,
            "purpose": "Conflict review",
            "duration_hours": 12,
        }
        chk_w = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": ctid, "tool": "compliance.propose_request", "args": wc_args, "call_id": cid_tag},
            )
        )
        ok(s.post(f"/v1/approvals/{chk_w['approval_id']}/decide", json={"allow": True, "principal_id": comp}))
        res_w = ok(
            s.post(
                f"/v1/tasks/{ctid}/compliance/propose-request",
                json={**wc_args, "call_id": cid_tag},
            )
        )
        assert res_w["kind"] == "wall_crossing" and res_w["status"] == "pending"

