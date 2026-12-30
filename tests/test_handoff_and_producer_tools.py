"""Tests for safe cross-session file handoffs (start_session(files=...), copy_to_room(files/artifacts)),
the 5 new producer tools (skills.list, pages.list, notifications.list, conclave.list_groups, conclave.list_channels),
and parameterized tool responses across Conclave core.
"""

from __future__ import annotations

import json
import uuid

from conftest import CoreFactory, ok
from session_svc.features import ensure_feature_catalog


def _ensure_lead_role(s) -> None:
    """Register lead only if absent in this test DB, with wildcard tools so other tests in the session aren't narrowed."""
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 1,
                "description": "lead test definition",
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "conclave.*",
                    "room_files.*",
                    "artifacts.*",
                    "grids.*",
                    "skills.*",
                    "pages.*",
                    "notifications.*",
                ],
            },
        )
    )


def _setup_role(s, role_name: str) -> None:
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": role_name,
                "version": 1,
                "description": "handoff & producer tools test role",
                "tools": [
                    "conclave.*",
                    "room_files.*",
                    "artifacts.*",
                    "grids.*",
                    "skills.*",
                    "pages.*",
                    "notifications.*",
                ],
            },
        )
    )


def _upload_file(
    s,
    space_id: str,
    actor: str,
    name: str,
    content: str,
    *,
    kind: str = "xlsx",
    label_groups: list[str] | None = None,
    meta: dict | None = None,
    tmp_path=None,
) -> dict:
    p = tmp_path / f"{uuid.uuid4().hex[:6]}_{name}"
    p.write_text(content, encoding="utf-8")
    return ok(
        s.post(
            f"/v1/spaces/{space_id}/uploads",
            json={
                "uploaded_by": actor,
                "uri": f"file://{p}",
                "name": name,
                "kind": kind,
                "size_bytes": len(p.read_bytes()),
                "meta": meta or {},
                "chunks": [{"ord": 0, "page": 1, "heading": "Sheet1", "text": content}],
                "label_groups": label_groups or [],
            },
        ),
        201,
    )


def test_start_session_with_files_clones_and_preserves_ifc(apps, tmp_path):
    """conclave.start_session(files=...) lists files on the Temporal card, clones artifacts + chunks + labels
    into the new personal session at epoch 1, injects new artifact_ids into the prompt, and blocks no-reshare/unscreened files."""
    f = CoreFactory(apps, prefix="hs")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_desk = f.group("desk")
    g_secret = f.group("secret")
    alice = f.principal("alice", groups=[g_desk, g_secret])
    bob = f.principal("bob", groups=[g_desk])

    sp_alice = f.space(alice, name="Alice Session 1", kind="personal")
    sp_shared = f.space(alice, [bob], name="Shared Room", kind="private")

    up_xlsx = _upload_file(s, sp_alice, alice, "portfolio.xlsx", "Issuer: Acme Corp, Notional $50m", kind="xlsx", tmp_path=tmp_path)
    up_secret = _upload_file(
        s, sp_alice, alice, "secret_deal.pdf", "Project Orion confidential memo", kind="pdf", label_groups=[g_secret], tmp_path=tmp_path
    )
    up_no_reshare = _upload_file(
        s, sp_alice, alice, "released_only.pdf", "Compliance release only", kind="pdf", tmp_path=tmp_path
    )
    f.sql("update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s", up_no_reshare["artifact_id"])

    up_pending = _upload_file(s, sp_alice, alice, "pending.pdf", "Still scanning", kind="pdf", tmp_path=tmp_path)
    f.sql("update artifact set classification_state = 'pending' where artifact_id = %s", up_pending["artifact_id"])

    task = f.task(sp_alice, alice, role=role)
    tid = task["task_id"]

    # Blocked: no_reshare file refused before card creation
    gate_nr = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.start_session",
                "args": {"title": "New Work", "brief": "Use files", "files": [up_no_reshare["artifact_id"]]},
                "call_id": "s_nr",
            },
        )
    )
    assert gate_nr["status"] == "declined" and "no-reshare" in gate_nr["reason"].lower()

    # Blocked: pending screening file refused
    gate_pend = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.start_session",
                "args": {"title": "New Work", "brief": "Use files", "files": [up_pending["artifact_id"]]},
                "call_id": "s_pend",
            },
        )
    )
    assert gate_pend["status"] == "declined" and "screening" in gate_pend["reason"].lower()

    # Valid start_session with 1 artifact_id and 1 exact filename (carrying restricted label g_secret!)
    args = {
        "title": "Follow-up Risk Model",
        "brief": "Re-underwrite Acme and Orion using the attached files.",
        "files": [up_xlsx["artifact_id"], "secret_deal.pdf"],
    }
    gate = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.start_session", "args": args, "call_id": "s_ok"},
        )
    )
    assert gate["status"] == "approval_required", gate
    apr = ok(s.get(f"/v1/approvals/{gate['approval_id']}", params={"viewer": alice}))
    confirm = apr["summary"]["confirm"]
    fields = dict(confirm["fields"])
    assert "portfolio.xlsx" in fields["Files carried over"]
    assert "secret_deal.pdf" in fields["Files carried over"]
    assert "- portfolio.xlsx" in confirm["text"]
    assert "- secret_deal.pdf" in confirm["text"]
    # Restricted label from secret_deal.pdf is propagated onto the approval card
    assert len(apr["summary"]["content_labels"]) >= 1

    # Approve and execute
    ok(s.post(f"/v1/approvals/{gate['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    out = ok(s.post(f"/v1/tasks/{tid}/conclave/start-session", json={**args, "call_id": "s_ok"}))
    # Idempotent replay returns identical parameterized dict
    assert ok(s.post(f"/v1/tasks/{tid}/conclave/start-session", json={**args, "call_id": "s_ok"})) == out
    assert out["kind"] == "space"
    assert out["space_id"].startswith("ps_")
    assert out["task_id"].startswith("t_")
    assert len(out["attached_files"]) == 2
    by_name = {x["name"]: x for x in out["attached_files"]}
    assert by_name["portfolio.xlsx"]["source_artifact_id"] == up_xlsx["artifact_id"]
    assert by_name["portfolio.xlsx"]["artifact_id"] != up_xlsx["artifact_id"]
    assert by_name["secret_deal.pdf"]["source_artifact_id"] == up_secret["artifact_id"]

    new_space_id = out["space_id"]
    new_task_id = out["task_id"]
    # Verify new session's launch prompt and task message contain the new artifact_ids and attachments
    l_row = f.sql("select prompt from agent_launch where task_id = %s", new_task_id)[0]
    assert "[ATTACHED FILES IN THIS SESSION]" in l_row["prompt"]
    assert by_name["portfolio.xlsx"]["artifact_id"] in l_row["prompt"]
    assert by_name["secret_deal.pdf"]["artifact_id"] in l_row["prompt"]
    m_row = f.sql("select body, label_ids from message where task_id = %s and kind = 'task'", new_task_id)[0]
    assert "[ATTACHED FILES IN THIS SESSION]" in m_row["body"]["prompt"]
    assert len(m_row["body"]["attachments"]) == 2
    assert len(m_row["label_ids"]) >= 1

    # Verify cloned file is immediately searchable & readable by the new session's agent using the new artifact_id
    # (start_chat_run creates task with role='lead'; register lead or temporarily update scope for test read)
    f.sql("update task set scope = %s where task_id = %s", ["room_files.*", "artifacts.*"], new_task_id)
    read_res = ok(
        s.post(
            f"/v1/tasks/{new_task_id}/room-files/read",
            json={"artifact_id": by_name["portfolio.xlsx"]["artifact_id"]},
        )
    )
    assert any("Acme Corp" in c["text"] for c in read_res["chunks"])

    # Verify secret_deal.pdf preserved its restricted label_ids on the cloned artifact!
    src_lids = f.sql("select label_ids from artifact where artifact_id = %s", up_secret["artifact_id"])[0]["label_ids"]
    dst_lids = f.sql("select label_ids from artifact where artifact_id = %s", by_name["secret_deal.pdf"]["artifact_id"])[0]["label_ids"]
    assert set(src_lids) <= set(dst_lids) and len(dst_lids) >= 1

    # Verify calling start_session(files=...) from a SHARED room redacts attached_files/space_id/title in reply
    shared_task = f.task(sp_shared, alice, role=role)
    sh_args = {"title": "Private Side Analysis", "brief": "Analyze Orion", "files": [up_secret["artifact_id"]]}
    sh_gate = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": shared_task["task_id"], "tool": "conclave.start_session", "args": sh_args, "call_id": "sh_1"},
        )
    )
    assert sh_gate["status"] == "approval_required"
    ok(s.post(f"/v1/approvals/{sh_gate['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    sh_out = ok(s.post(f"/v1/tasks/{shared_task['task_id']}/conclave/start-session", json={**sh_args, "call_id": "sh_1"}))
    assert "attached_files" not in sh_out
    assert "space_id" not in sh_out
    assert "title" not in sh_out
    assert "secret_deal" not in json.dumps(sh_out)

    f.sql("update agent_launch set status = 'cancelled' where space_id = %s", new_space_id)
    f.sql("update agent_launch set status = 'cancelled' where requested_by = %s", alice)


def test_copy_to_room_supports_uploaded_files_and_enforces_ifc(apps, tmp_path):
    """conclave.copy_to_room copies uploaded files & inline artifacts with chunks + labels, and blocks restricted files
    when destination room members lack clearance."""
    f = CoreFactory(apps, prefix="cr")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_desk = f.group("desk")
    g_secret = f.group("secret")
    alice = f.principal("alice", groups=[g_desk, g_secret])
    bob = f.principal("bob", groups=[g_desk])

    sp_alice = f.space(alice, name="Alice Private", kind="personal")
    sp_shared = f.space(alice, [bob], name="Team Room", kind="private")
    sp_secret_room = f.space(alice, name="Alice Solo Room", kind="private")

    clean_file = _upload_file(s, sp_alice, alice, "model.xlsx", "Revenue $100m, EBITDA $25m", kind="xlsx", tmp_path=tmp_path)
    secret_file = _upload_file(
        s, sp_alice, alice, "restricted.pdf", "Top secret covenant waiver", kind="pdf", label_groups=[g_secret], tmp_path=tmp_path
    )
    nr_file = _upload_file(s, sp_alice, alice, "norelease.pdf", "Compliance release", kind="pdf", tmp_path=tmp_path)
    f.sql("update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s", nr_file["artifact_id"])

    task = f.task(sp_alice, alice, role=role)
    tid = task["task_id"]

    # 1. Restricted file CANNOT be copied to Team Room where Bob lacks g_secret clearance
    gate_blocked = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.copy_to_room",
                "args": {"item": secret_file["artifact_id"], "room": sp_shared},
                "call_id": "cp_blk",
            },
        )
    )
    assert gate_blocked["status"] == "declined" and "not everyone" in gate_blocked["reason"].lower()

    # 2. no_reshare file CANNOT be copied anywhere
    gate_nr = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.copy_to_room",
                "args": {"item": nr_file["artifact_id"], "room": sp_secret_room},
                "call_id": "cp_nr",
            },
        )
    )
    assert gate_nr["status"] == "declined" and "no-reshare" in gate_nr["reason"].lower()

    # 3. Clean uploaded file CAN be copied to Team Room after confirmation, with full chunks + parameterized reply
    args = {"item": clean_file["artifact_id"], "room": sp_shared}
    gate_ok = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.copy_to_room", "args": args, "call_id": "cp_ok"},
        )
    )
    assert gate_ok["status"] == "approval_required"
    apr = ok(s.get(f"/v1/approvals/{gate_ok['approval_id']}", params={"viewer": alice}))
    assert "model.xlsx (xlsx)" in dict(apr["summary"]["confirm"]["fields"])["What"]

    ok(s.post(f"/v1/approvals/{gate_ok['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    out = ok(s.post(f"/v1/tasks/{tid}/conclave/copy-to-room", json={**args, "call_id": "cp_ok"}))
    assert ok(s.post(f"/v1/tasks/{tid}/conclave/copy-to-room", json={**args, "call_id": "cp_ok"})) == out
    assert out["kind"] == "artifact"
    assert out["artifact_id"].startswith("art_") and out["artifact_id"] != clean_file["artifact_id"]
    assert out["source_artifact_id"] == clean_file["artifact_id"]
    assert out["space_id"] == sp_shared
    assert out["name"] == "model.xlsx"

    # Bob's task in Team Room can immediately read the copied file via room_files__read!
    bob_task = f.task(sp_shared, bob, role=role)
    read_bob = ok(
        s.post(f"/v1/tasks/{bob_task['task_id']}/room-files/read", json={"artifact_id": out["artifact_id"]})
    )
    assert any("EBITDA $25m" in c["text"] for c in read_bob["chunks"])


def test_five_new_producer_tools_and_shared_room_isolation(apps):
    """Verify skills.list, pages.list, notifications.list, conclave.list_groups, and conclave.list_channels
    including shared-room intersection, private-only gating, and feature/promotion enforcement."""
    f = CoreFactory(apps, prefix="prod")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_shared = f.group("shared")
    g_secret = f.group("secret")
    g_other = f.group("other")
    alice = f.principal("alice", groups=[g_shared, g_secret])
    bob = f.principal("bob", groups=[g_shared, g_other])
    admin = f.principal("admin", groups=[g_shared])
    f.role(admin, "platform_admin")

    div_id = f.uid("div")
    ok(
        s.post(
            "/v1/divisions",
            json={"actor": admin, "division_id": div_id, "display_name": "Credit Div", "group_ids": [g_shared]},
        )
    )
    sp_div = f.space(alice, name="Credit Desk", kind="division", admission=[[g_shared]], division_id=div_id)

    sp_alice = f.space(alice, name="Alice Home", kind="personal")
    sp_shared = f.space(alice, [bob], name="Alice+Bob Room", kind="private")

    t_priv = f.task(sp_alice, alice, role=role)["task_id"]
    t_shared = f.task(sp_shared, alice, role=role)["task_id"]
    t_div = f.task(sp_div, alice, role=role)["task_id"]

    # 1. conclave.list_groups — personal sees both g_shared and g_secret; shared room sees ONLY intersection (g_shared)!
    grp_priv = ok(s.post(f"/v1/tasks/{t_priv}/conclave/list-groups", json={}))
    priv_gids = {g["group_id"] for g in grp_priv["groups"]}
    assert g_shared in priv_gids and g_secret in priv_gids
    assert any(d["division_id"] == div_id for d in grp_priv["divisions"])

    grp_shared = ok(s.post(f"/v1/tasks/{t_shared}/conclave/list-groups", json={}))
    shared_gids = {g["group_id"] for g in grp_shared["groups"]}
    assert g_shared in shared_gids
    assert g_secret not in shared_gids and g_other not in shared_gids

    grp_div = ok(s.post(f"/v1/tasks/{t_div}/conclave/list-groups", json={}))
    div_gids = {g["group_id"] for g in grp_div["groups"]}
    assert div_gids == {g_shared}
    assert g_secret not in div_gids

    # 2. conclave.list_channels — returns only active bindings for this space, never secrets/webhooks
    bnd = ok(
        s.post(
            "/v1/channel-bindings",
            json={
                "actor": alice,
                "space_id": sp_shared,
                "provider": "teams",
                "external_channel_id": f"ext_{uuid.uuid4().hex[:8]}",
                "external_channel_name": "Deal Desk Teams",
                "webhook_url": "",
            },
        )
    )
    ch_shared = ok(s.get(f"/v1/tasks/{t_shared}/conclave/list-channels", params={"provider": "teams"}))
    assert ch_shared["count"] == 1
    assert ch_shared["channels"][0]["binding_id"] == bnd["binding_id"]
    assert ch_shared["channels"][0]["external_channel_name"] == "Deal Desk Teams"
    assert "signing_secret" not in ch_shared["channels"][0]
    assert "webhook_url" not in ch_shared["channels"][0]
    # Personal session does NOT see sp_shared's channel binding
    assert ok(s.get(f"/v1/tasks/{t_priv}/conclave/list-channels"))["count"] == 0

    # 3. skills.list — active skills + disabled personal drafts ONLY in personal session
    sk_active = ok(
        s.post(
            "/v1/skills",
            json={
                "actor": alice,
                "slug": f"active-{uuid.uuid4().hex[:6]}",
                "scope": "personal",
                "name": "Active Memo Skill",
                "instructions": "Write a memo.",
                "enabled": True,
            },
        ),
        201,
    )
    sk_draft = ok(
        s.post(
            "/v1/skills",
            json={
                "actor": alice,
                "slug": f"draft-{uuid.uuid4().hex[:6]}",
                "scope": "personal",
                "name": "Hidden Draft Skill",
                "instructions": "Draft instructions.",
                "enabled": False,
            },
        ),
        201,
    )
    sk_no_draft = ok(s.get(f"/v1/tasks/{t_priv}/skills/list", params={"scope": "personal"}))
    assert {x["skill_id"] for x in sk_no_draft["skills"]} == {sk_active["skill_id"]}
    sk_with_draft = ok(
        s.get(f"/v1/tasks/{t_priv}/skills/list", params={"scope": "personal", "include_disabled": "true"})
    )
    assert {x["skill_id"] for x in sk_with_draft["skills"]} == {sk_active["skill_id"], sk_draft["skill_id"]}
    # Shared room NEVER sees personal active or disabled draft skills
    sk_shared = ok(
        s.get(f"/v1/tasks/{t_shared}/skills/list", params={"scope": "personal", "include_disabled": "true"})
    )
    assert sk_shared["count"] == 0

    # 4. pages.list — lists visible session pages and hides audience='owner' in shared rooms (M4)
    pg_session = ok(
        s.post(
            f"/v1/tasks/{t_shared}/pages",
            json={"title": "Team Dashboard", "html": "<!doctype html><html><body>Team</body></html>"},
        ),
        201,
    )
    pg_owner = ok(
        s.post(
            f"/v1/tasks/{t_shared}/pages",
            json={"title": "Alice Only Page", "html": "<!doctype html><html><body>Mine</body></html>", "only_me": True},
        ),
        201,
    )
    pages_alice = ok(s.get(f"/v1/tasks/{t_shared}/pages"))
    assert {p["page_id"] for p in pages_alice["pages"]} == {pg_session["page_id"]}
    assert s.get(f"/v1/tasks/{t_shared}/pages/{pg_owner['page_id']}").status_code == 404
    t_bob_shared = f.task(sp_shared, bob, role=role)["task_id"]
    pages_bob = ok(s.get(f"/v1/tasks/{t_bob_shared}/pages"))
    assert {p["page_id"] for p in pages_bob["pages"]} == {pg_session["page_id"]}
    # In a solo personal session, audience='owner' pages ARE visible to their owner
    pg_priv_owner = ok(
        s.post(
            f"/v1/tasks/{t_priv}/pages",
            json={"title": "Alice Solo Page", "html": "<!doctype html><html><body>Solo</body></html>", "only_me": True},
        ),
        201,
    )
    pages_priv = ok(s.get(f"/v1/tasks/{t_priv}/pages"))
    assert {p["page_id"] for p in pages_priv["pages"]} == {pg_priv_owner["page_id"]}
    assert ok(s.get(f"/v1/tasks/{t_priv}/pages/{pg_priv_owner['page_id']}"))["title"] == "Alice Solo Page"

    # 5. notifications.list — works in personal session, strictly refused in shared room
    ntf_id = f"ntf_{uuid.uuid4().hex[:10]}"
    f.sql(
        """insert into notification (notification_id, principal_id, kind, severity, title, body, link, space_id, label_ids)
           values (%s, %s, 'mention', 'info', 'You were mentioned', 'Please review Q4 numbers', %s, %s, '{}')""",
        ntf_id, alice, f"/spaces/{sp_shared}", sp_shared,
    )
    ntf_res = ok(s.get(f"/v1/tasks/{t_priv}/notifications", params={"unread": "true"}))
    assert any(n["notification_id"] == ntf_id for n in ntf_res["notifications"])
    assert ntf_res["unread_count"] >= 1
    assert s.get(f"/v1/tasks/{t_shared}/notifications").status_code == 403

    # 6. Promoted approval enforcement on a newly added producer tool (pages.list)
    ok(s.put("/v1/tool-approvals/pages.list", json={"actor": admin, "mode": "required"}))
    try:
        assert s.get(f"/v1/tasks/{t_shared}/pages").status_code == 403
        # Feature kill switch also blocks pages.list
        with f.tx() as conn:
            ensure_feature_catalog(conn)
        ok(s.post("/v1/features/pages/kill", json={"actor": admin, "killed": True, "reason": "test"}))
        try:
            assert s.get(f"/v1/tasks/{t_shared}/pages").status_code == 403
        finally:
            ok(s.post("/v1/features/pages/kill", json={"actor": admin, "killed": False, "reason": "reset"}))
    finally:
        ok(s.delete("/v1/tool-approvals/pages.list", params={"actor": admin}))


def test_parameterized_find_work_read_item_and_grids(apps, tmp_path):
    """find_work, read_item, grids.list, grids.read, and save_draft return explicit typed parameter IDs."""
    f = CoreFactory(apps, prefix="prm")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    alice = f.principal("alice")
    sp = f.space(alice, name="Alice Work", kind="personal")
    up = _upload_file(s, sp, alice, "lease.pdf", "Governing law: State of New York", kind="pdf", tmp_path=tmp_path)

    # Create a review grid in the room
    grid = ok(
        s.post(
            f"/v1/spaces/{sp}/grids",
            json={
                "created_by": alice,
                "title": "Lease Grid",
                "questions": [{"title": "Law", "question": "Governing law?"}],
                "artifact_ids": [up["artifact_id"]],
            },
        ),
        201,
    )
    gid = grid["grid_id"]

    t = f.task(sp, alice, role=role)["task_id"]

    # grids.list includes grid_id and columns with column_id
    gl = ok(s.post(f"/v1/tasks/{t}/grids/list", json={}))
    assert len(gl["items"]) == 1
    assert gl["items"][0]["grid_id"] == gid
    col_id = gl["items"][0]["columns"][0]["column_id"]
    assert col_id.startswith("gcl_")

    # grids.read includes top-level columns, per-row row_id + artifact_id, and per-answer column_id
    gr = ok(s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": gid}))
    assert gr["grid_id"] == gid
    assert gr["columns"][0]["column_id"] == col_id
    assert gr["items"][0]["row_id"].startswith("grw_")
    assert gr["items"][0]["artifact_id"] == up["artifact_id"]
    assert gr["items"][0]["answers"][0]["column_id"] == col_id

    # conclave.find_work returns item_id, read_kind, space_id, and typed artifact_id / grid_id
    fw = ok(s.post(f"/v1/tasks/{t}/conclave/find-work", json={"query": "Lease"}))
    by_kind = {i["read_kind"]: i for i in fw["items"]}
    assert by_kind["file"]["item_id"] == up["artifact_id"]
    assert by_kind["file"]["artifact_id"] == up["artifact_id"]
    assert by_kind["file"]["space_id"] == sp
    assert by_kind["grid"]["item_id"] == gid
    assert by_kind["grid"]["grid_id"] == gid

    # conclave.read_item returns item_id + typed IDs
    ri_file = ok(s.post(f"/v1/tasks/{t}/conclave/read-item", json={"kind": "file", "item_id": up["artifact_id"]}))
    assert ri_file["item_id"] == up["artifact_id"] and ri_file["artifact_id"] == up["artifact_id"]
    ri_grid = ok(s.post(f"/v1/tasks/{t}/conclave/read-item", json={"kind": "grid", "item_id": gid}))
    assert ri_grid["grid_id"] == gid and ri_grid["columns"][0]["column_id"] == col_id
    assert ri_grid["items"][0]["row_id"].startswith("grw_")

    # conclave.save_draft returns skill_id + slug for skills and workflow_id for workflows
    sk_out = ok(
        s.post(
            f"/v1/tasks/{t}/conclave/save-draft",
            json={"kind": "skill", "name": "Covenant Check", "instructions": "Check covenants.", "call_id": "dr_sk"},
        )
    )
    assert sk_out["skill_id"].startswith("skl_") and sk_out["slug"]
    wf_out = ok(
        s.post(
            f"/v1/tasks/{t}/conclave/save-draft",
            json={"kind": "workflow", "name": "Daily Watch", "instructions": "Watch covenants.", "call_id": "dr_wf"},
        )
    )
    assert wf_out["workflow_id"].startswith("wf_")
    # L9: grids.read columns stay compact (no 1,000-char question field repeated on every page)
    assert "question" not in gr["columns"][0]
    f.sql("update agent_launch set status = 'cancelled' where space_id = %s", sp)


def test_audit_pass4_regressions(apps, tmp_path):
    """Comprehensive regression suite covering every High, Medium, and Low finding from the Opus 5.6 audit."""
    from session_svc.helpers import rooms_behind
    from session_svc.platform_making import canonical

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

    # M6: Empty/omitted `files` stays out of canonical start_session digest for backward compatibility
    assert canonical("conclave.start_session", {"title": "T", "brief": "B"}) == {"title": "T", "brief": "B"}
    assert canonical("conclave.start_session", {"title": "T", "brief": "B", "files": []}) == {"title": "T", "brief": "B"}
    assert canonical("conclave.start_session", {"title": "T", "brief": "B", "files": ["art_1"]}) == {
        "title": "T", "brief": "B", "files": ["art_1"],
    }

    # H1 + M2 + L2 + L3: Compliance rule on Origin Room MUST follow clones across second runs and clone-of-clone!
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
            s, sp_origin, alice, "origin.xlsx", "Revenue $80m", kind="xlsx",
            meta={"raw_sha256": "abc123sha", "import_idempotency_key": "idem_secret_key"},
            tmp_path=tmp_path,
        )
        t_orig = f.task(sp_origin, alice, role=role)["task_id"]
        # Start a new session carrying origin.xlsx (needs requester + compliance)
        s_args = {"title": "Handoff Session", "brief": "Work on origin", "files": [orig_file["artifact_id"]]}
        g1 = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": t_orig, "tool": "conclave.start_session", "args": s_args, "call_id": "h1_s"}))
        assert [st["role"] for st in g1["stages"]] == ["requester", "compliance"]
        ok(s.post(f"/v1/approvals/{g1['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ok(s.post(f"/v1/approvals/{g1['approval_id']}/decide", json={"principal_id": comp, "allow": True}))
        out1 = ok(s.post(f"/v1/tasks/{t_orig}/conclave/start-session", json={**s_args, "call_id": "h1_s"}))
        # Private room (even solo) is not kind='personal', so _reply redacts details and returns link only
        assert "space_id" not in out1 and "attached_files" not in out1
        new_sp = out1["link"].rpartition("/")[2]
        clone1_id = f.sql("select artifact_id from artifact where space_id = %s", new_sp)[0]["artifact_id"]

        # M2: Cloned artifact emitted file.text_ready so room monitors notice it
        ev_rows = f.sql("select kind, space_id from domain_event where ref_id = %s and kind = 'file.text_ready'", clone1_id)
        assert len(ev_rows) >= 1 and ev_rows[0]["space_id"] == new_sp

        # L3: Cloned artifact meta omits import_idempotency_key and private copied_from_* keys
        clone1_meta = f.sql("select meta from artifact where artifact_id = %s", clone1_id)[0]["meta"]
        assert "import_idempotency_key" not in clone1_meta
        assert "copied_from_space_id" not in clone1_meta
        assert "copied_from_artifact_id" not in clone1_meta

        # H1: Second run in the new session copying clone1 to sp_mid STILL triggers Origin Room's compliance stage!
        t_second = f.task(new_sp, alice, role=role)["task_id"]
        with f.tx() as conn:
            assert sp_origin in rooms_behind(conn, things=[clone1_id])
        c2_args = {"item": clone1_id, "room": sp_mid}
        g2 = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": t_second, "tool": "conclave.copy_to_room", "args": c2_args, "call_id": "h1_c2"}))
        assert [st["role"] for st in g2["stages"]] == ["requester", "compliance"]
        ok(s.post(f"/v1/approvals/{g2['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ok(s.post(f"/v1/approvals/{g2['approval_id']}/decide", json={"principal_id": comp, "allow": True}))
        out2 = ok(s.post(f"/v1/tasks/{t_second}/conclave/copy-to-room", json={**c2_args, "call_id": "h1_c2"}))
        clone2_id = out2["artifact_id"]

        # H1: Clone-of-a-clone still traces back to sp_origin!
        with f.tx() as conn:
            assert sp_origin in rooms_behind(conn, things=[clone2_id])

        # L2: From a personal session, copying another file later into the started session does NOT mutate replayed attached_files!
        f_l2_1 = _upload_file(s, sp_priv, alice, "first_l2.xlsx", "First sheet", kind="xlsx", tmp_path=tmp_path)
        f_l2_2 = _upload_file(s, sp_priv, alice, "second_l2.xlsx", "Second sheet", kind="xlsx", tmp_path=tmp_path)
        t_priv_l2 = f.task(sp_priv, alice, role=role)["task_id"]
        l2_args = {"title": "L2 Replay Session", "brief": "Start with one file", "files": [f_l2_1["artifact_id"]]}
        g_l2 = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": t_priv_l2, "tool": "conclave.start_session", "args": l2_args, "call_id": "l2_st"}))
        ok(s.post(f"/v1/approvals/{g_l2['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        l2_out = ok(s.post(f"/v1/tasks/{t_priv_l2}/conclave/start-session", json={**l2_args, "call_id": "l2_st"}))
        assert len(l2_out["attached_files"]) == 1
        cp_extra = {"item": f_l2_2["artifact_id"], "room": l2_out["space_id"]}
        ge = ok(s.post("/v1/tasks/check-tool-approval", json={"task_id": t_priv_l2, "tool": "conclave.copy_to_room", "args": cp_extra, "call_id": "l2_cp"}))
        ok(s.post(f"/v1/approvals/{ge['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ok(s.post(f"/v1/tasks/{t_priv_l2}/conclave/copy-to-room", json={**cp_extra, "call_id": "l2_cp"}))
        replayed = ok(s.post(f"/v1/tasks/{t_priv_l2}/conclave/start-session", json={**l2_args, "call_id": "l2_st"}))
        assert replayed == l2_out and len(replayed["attached_files"]) == 1

        f.sql("update agent_launch set status = 'cancelled' where space_id in (%s, %s)", new_sp, l2_out["space_id"])
    finally:
        f.sql("delete from approval_policy where policy_id = %s", rule)

    # H2: Verification gate blocks unverified agent memo copy, agent clone keeps uploaded_by=None & origin_is_agent=True,
    #     and start_session inherits strictest verification_mode!
    sp_ver = f.space(alice, name="Verified Room", kind="private")
    f.sql("update space set verification_mode = 'required', verification_changed_by = %s where space_id = %s", alice, sp_ver)
    with f.tx() as conn:
        ensure_feature_catalog(conn)
    orig_ver_enabled = f.sql("select default_enabled from feature_flag where feature_key = 'verification.answers'")[0]["default_enabled"]
    f.sql("update feature_flag set default_enabled = true where feature_key = 'verification.answers'")
    try:
        t_ver = f.task(sp_ver, alice, role=role)["task_id"]
        agent_memo = ok(
            s.post(
                f"/v1/tasks/{t_ver}/artifacts",
                json={"title": "Unverified Memo", "name": "memo.md", "render_mode": "markdown", "content": "Unchecked figures: $99m"},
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

        # Start session from verified room inherits verification_mode = 'required'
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
        ok(s.post(f"/v1/approvals/{gs_ver['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
        ver_out = ok(
            s.post(
                f"/v1/tasks/{t_ver}/conclave/start-session",
                json={"title": "From Verified", "brief": "Continue work", "call_id": "h2_st"},
            )
        )
        ver_sp = ver_out["link"].rpartition("/")[2]
        assert f.sql("select verification_mode from space where space_id = %s", ver_sp)[0]["verification_mode"] == "required"
        f.sql("update agent_launch set status = 'cancelled' where space_id = %s", ver_sp)
    finally:
        f.sql("update feature_flag set default_enabled = %s where feature_key = 'verification.answers'", orig_ver_enabled)

    # H3: Unscreened binary (no file_text + no chunks, or no_text) refused for shared room; allowed solo with unscreened_copy=True and blocked on later shared copy!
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

    # Solo start_session allows it, marks origin_is_agent=True, uploaded_by=None, unscreened_copy=True
    g_h3_solo = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t_priv,
                "tool": "conclave.start_session",
                "args": {"title": "Solo Unscreened", "brief": "Use export", "files": [unscreened_art["artifact_id"]]},
                "call_id": "h3_solo",
            },
        )
    )
    ok(s.post(f"/v1/approvals/{g_h3_solo['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    h3_out = ok(
        s.post(
            f"/v1/tasks/{t_priv}/conclave/start-session",
            json={"title": "Solo Unscreened", "brief": "Use export", "files": [unscreened_art["artifact_id"]], "call_id": "h3_solo"},
        )
    )
    solo_clone_id = h3_out["attached_files"][0]["artifact_id"]
    sc_row = f.sql("select uploaded_by, origin_is_agent, unscreened_copy from artifact where artifact_id = %s", solo_clone_id)[0]
    assert sc_row["uploaded_by"] is None and sc_row["origin_is_agent"] is True and sc_row["unscreened_copy"] is True
    # Later copy of solo_clone_id to shared room MUST be refused!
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

    # M7: no_reshare on diagram AND matching content_sha256 on another file are both refused!
    diag = ok(s.post(f"/v1/spaces/{sp_priv}/diagrams", json={"created_by": alice, "title": "NR Diag"}), 201)
    f.sql("update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s", diag["diagram_id"])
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

    nr_src = _upload_file(s, sp_priv, alice, "nr_orig.txt", "same secret body", kind="text", meta={"raw_sha256": "dup_nr_hash_1"}, tmp_path=tmp_path)
    dup_src = _upload_file(s, sp_mid, alice, "dup_copy.txt", "same secret body", kind="text", meta={"raw_sha256": "dup_nr_hash_1"}, tmp_path=tmp_path)
    f.sql("update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s", nr_src["artifact_id"])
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

    # M3 + L1 + L7: Linked Teams channel restricts list_groups to declared groups, killing microsoft_teams hides Teams in list_channels, and both write read_log!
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
    assert grp_teams["groups"] == []  # private room has no declared admission groups and is Teams-bridged!
    ch_before = ok(s.get(f"/v1/tasks/{t_sh}/conclave/list-channels"))
    assert ch_before["count"] == 1 and ch_before["channels"][0]["binding_id"] == bnd["binding_id"]
    assert f.sql("select count(*)::int as n from read_log where task_id = %s and object_ref = %s", t_sh, f"channels:{sp_shared}")[0]["n"] >= 1
    with f.tx() as conn:
        ensure_feature_catalog(conn)
    ok(s.post("/v1/features/microsoft_teams/kill", json={"actor": admin, "killed": True, "reason": "l1 test"}))
    try:
        ch_killed = ok(s.get(f"/v1/tasks/{t_sh}/conclave/list-channels"))
        assert ch_killed["count"] == 0
    finally:
        ok(s.post("/v1/features/microsoft_teams/kill", json={"actor": admin, "killed": False, "reason": "reset"}))

    # M5 + L8: notifications.list logs per-notification from_space in read_log AND is stopped when platform_tools is killed!
    ntf_id = f"ntf_{uuid.uuid4().hex[:10]}"
    f.sql(
        """insert into notification (notification_id, principal_id, kind, severity, title, body, link, space_id, label_ids)
           values (%s, %s, 'mention', 'info', 'Room Origin Alert', 'Check origin', %s, %s, '{}')""",
        ntf_id, alice, f"/spaces/{sp_origin}", sp_origin,
    )
    t_ntf = f.task(sp_priv, alice, role=role)["task_id"]
    ok(s.get(f"/v1/tasks/{t_ntf}/notifications"))
    rl = f.sql("select evidence from read_log where task_id = %s and object_ref = %s", t_ntf, ntf_id)
    assert rl and rl[0]["evidence"].get("from_space") == sp_origin
    ok(s.post("/v1/features/platform_tools/kill", json={"actor": admin, "killed": True, "reason": "l8 test"}))
    try:
        assert s.get(f"/v1/tasks/{t_ntf}/notifications").status_code == 403
    finally:
        ok(s.post("/v1/features/platform_tools/kill", json={"actor": admin, "killed": False, "reason": "reset"}))

    # L3 (shared-room copy reply omits private source_artifact_id) + L4 (shared-room pending private file gives neutral 404)
    priv_clean = _upload_file(s, sp_priv, alice, "clean_from_priv.txt", "Safe content", kind="text", tmp_path=tmp_path)
    priv_pending = _upload_file(s, sp_priv, alice, "priv_pending.txt", "Pending", kind="text", tmp_path=tmp_path)
    f.sql("update artifact set classification_state = 'pending' where artifact_id = %s", priv_pending["artifact_id"])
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

    # L6: skills.list(scope='global') is not shadowed by a personal skill with the same slug!
    shared_slug = f"dup-{uuid.uuid4().hex[:6]}"
    g_sk = ok(
        s.post(
            "/v1/skills",
            json={"actor": admin, "slug": shared_slug, "scope": "global", "name": "Global Skill", "instructions": "Global", "enabled": True},
        ),
        201,
    )
    ok(
        s.post(
            "/v1/skills",
            json={"actor": alice, "slug": shared_slug, "scope": "personal", "name": "Personal Override", "instructions": "Personal", "enabled": True},
        ),
        201,
    )
    sk_glob = ok(s.get(f"/v1/tasks/{t_priv}/skills/list", params={"scope": "global", "q": shared_slug}))
    assert any(x["skill_id"] == g_sk["skill_id"] for x in sk_glob["skills"])

    # Newcomer joining destination room after approval still refuses copy_to_room (409)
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

    # L9: grids.read omits verbose 1,000-char column question text from top-level `columns`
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

