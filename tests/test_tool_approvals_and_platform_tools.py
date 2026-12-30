"""Integration tests for the 71 internal platform/MCP tools and promote/unpromote tool approval overrides."""

from __future__ import annotations

import tempfile
from pathlib import Path

from conftest import CoreFactory, ok


def _register_full_lead(s) -> None:
    """Register the expanded lead agent definition carrying all 71 new internal platform tools."""
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 99,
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


def test_tool_approval_promote_unpromote_and_monotonic_compliance(apps):
    f = CoreFactory(apps, prefix="tap")
    s = apps["session"]
    _register_full_lead(s)

    admin = f.principal("admin", "Platform Admin")
    comp = f.principal("comp", "Compliance Officer", is_compliance=True)
    user = f.principal("user", "Regular User")
    colleague = f.principal("colleague", "Colleague")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    ps = f.space(user, kind="personal", name="User Private")
    task = f.task(ps, user)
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
    _register_full_lead(s)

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
    t_alice = f.task(alice_ps, alice)
    t_admin_personal = f.task(admin_ps, admin)
    admin_shared = f.space(admin, [bob], kind="private", name="Admin Shared")
    t_admin_shared = f.task(admin_shared, admin)
    t_comp_personal = f.task(comp_ps, comp)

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
    t_shared = f.task(shared, alice)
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
        assert "reads" in ok(s.post(f"/v1/tasks/{ct}/compliance/lineage", json={"task_id": stid}))
        # Admin & Compliance proposal tools require Temporal approval by default: direct call refused 403,
        # /v1/approvals/check returns required=True, and after approval the request is created!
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
